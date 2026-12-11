using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using ILSpyDecompilerService;
using ILSpyDecompilerService.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Minio;
using Minio.DataModel.Args;
using Minio.DataModel.Encryption;
using Xunit;

namespace ILSpyDecompilerService.Tests
{
    public class ObjectKeyServiceTests
    {
        private const string ProjectId = "0b9c1c7e-6a59-4c4b-9d4e-3a3f1d2b7c11";
        private static readonly Guid Id = Guid.Parse(ProjectId);

        /// <summary>A fake sidecar: answers every request with the status (and a key when 200), and records them.</summary>
        private sealed class FakeSidecar : HttpMessageHandler
        {
            public HttpStatusCode Status { get; init; } = HttpStatusCode.OK;
            public bool Active { get; init; } = true;
            public bool Unreachable { get; init; }
            public List<(string Url, string Body, string? Token)> Requests { get; } = new();

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
            {
                if (Unreachable)
                    throw new HttpRequestException("connection refused");
                var token = request.Headers.TryGetValues("dapr-api-token", out var v) ? v.Single() : null;
                Requests.Add((request.RequestUri!.ToString(), await request.Content!.ReadAsStringAsync(ct), token));
                var response = new HttpResponseMessage(Status);
                if (Status == HttpStatusCode.OK)
                {
                    var key = Convert.ToBase64String(Encoding.ASCII.GetBytes(new string('k', 32)));
                    response.Content = new StringContent(
                        $"{{\"project_id\":\"{ProjectId}\",\"key\":\"{key}\",\"active\":{(Active ? "true" : "false")}}}",
                        Encoding.UTF8, "application/json");
                }
                return response;
            }
        }

        private static DaprObjectKeySource Source(FakeSidecar sidecar, Func<DateTime>? now = null) =>
            new(new HttpClient(sidecar), "3512", "tok", now);

        [Fact]
        public async Task ReturnsAndCachesTheKey()
        {
            var sidecar = new FakeSidecar();
            var source = Source(sidecar);
            var key = await source.GetAsync(Id, write: false);
            Assert.Equal(ProjectId, key.ProjectId);
            Assert.Equal(32, key.Key.Length);
            Assert.Equal($"{ProjectId}/obj", key.ObjectName("obj"));
            Assert.DoesNotContain("kkkk", key.ToString());
            await source.GetAsync(Id, write: true);
            var request = Assert.Single(sidecar.Requests);
            Assert.Equal("http://localhost:3512/v1.0/invoke/web-api/method/internal/object-keys", request.Url);
            Assert.Contains($"\"project_id\":\"{ProjectId}\"", request.Body);
            Assert.Contains("\"write\":false", request.Body);
            Assert.Equal("tok", request.Token);
        }

        [Fact]
        public async Task RefetchesAfterTheCacheExpires()
        {
            var sidecar = new FakeSidecar();
            var now = DateTime.UtcNow;
            var source = Source(sidecar, () => now);
            await source.GetAsync(Id, false);
            now += DaprObjectKeySource.CacheDuration + TimeSpan.FromSeconds(1);
            await source.GetAsync(Id, false);
            Assert.Equal(2, sidecar.Requests.Count);
        }

        [Fact]
        public async Task WriteToAClosedProjectIsRefused()
        {
            var source = Source(new FakeSidecar { Active = false });
            await source.GetAsync(Id, false);
            await Assert.ThrowsAsync<ProjectClosedException>(() => source.GetAsync(Id, true));
        }

        [Fact]
        public async Task AnAnswerForAnotherProjectIsRefused()
        {
            await Assert.ThrowsAsync<KeyServiceException>(
                () => Source(new FakeSidecar()).GetAsync(Guid.Parse("7d1f0f7a-2b1c-4f2e-8a8b-1c2d3e4f5a6b"), false));
        }

        [Fact]
        public async Task StatusesMapToExceptions()
        {
            await Assert.ThrowsAsync<NoObjectKeyException>(() => Source(new FakeSidecar { Status = HttpStatusCode.NotFound }).GetAsync(Id, false));
            await Assert.ThrowsAsync<ProjectClosedException>(() => Source(new FakeSidecar { Status = HttpStatusCode.Conflict }).GetAsync(Id, true));
            await Assert.ThrowsAsync<KeyServiceException>(() => Source(new FakeSidecar { Status = HttpStatusCode.InternalServerError }).GetAsync(Id, false));
            await Assert.ThrowsAsync<KeyServiceException>(() => Source(new FakeSidecar { Unreachable = true }).GetAsync(Id, false));
            await Assert.ThrowsAsync<NoObjectKeyException>(() => Source(new FakeSidecar()).GetAsync(Guid.Empty, false));
        }

        /// <summary>
        /// Opt-in: against a real S3 store over plain HTTP (NEMESIS_TEST_S3_ENDPOINT, _ACCESS_KEY, _SECRET_KEY, _BUCKET),
        /// objects are stored and read with SSE-C; reads without the key or with another key are refused.
        /// </summary>
        [Fact]
        public async Task SseCOverPlainHttpAgainstARealStore()
        {
            var endpoint = Environment.GetEnvironmentVariable("NEMESIS_TEST_S3_ENDPOINT");
            if (string.IsNullOrEmpty(endpoint))
                return;
            Environment.SetEnvironmentVariable("S3_ENDPOINT", endpoint);
            Environment.SetEnvironmentVariable("S3_ACCESS_KEY", Environment.GetEnvironmentVariable("NEMESIS_TEST_S3_ACCESS_KEY"));
            Environment.SetEnvironmentVariable("S3_SECRET_KEY", Environment.GetEnvironmentVariable("NEMESIS_TEST_S3_SECRET_KEY"));
            var bucket = Environment.GetEnvironmentVariable("NEMESIS_TEST_S3_BUCKET")!;
            Environment.SetEnvironmentVariable("S3_BUCKET", bucket);
            S3StorageService.ScratchRoot = Path.Combine(Path.GetTempPath(), $"nemesis-test-{Guid.NewGuid()}");
            var storage = new S3StorageService(NullLogger<S3StorageService>.Instance);
            var key = new ObjectKey(Guid.NewGuid().ToString(), Enumerable.Range(0, 32).Select(i => (byte)i).ToArray(), true);

            // A multipart upload (over 5 MiB) and a small one
            foreach (var size in new[] { 7 * 1024 * 1024 + 3, 1000 })
            {
                var content = new byte[size];
                new Random(size).NextBytes(content);
                var source = Path.GetTempFileName();
                await File.WriteAllBytesAsync(source, content);
                var objectId = Guid.NewGuid().ToString();
                await storage.UploadFileAsync(key, source, objectId);

                var downloaded = await storage.DownloadFileAsync(key, objectId);
                Assert.StartsWith(Path.Combine(S3StorageService.ScratchRoot, key.ProjectId), downloaded);
                Assert.Equal(content, await File.ReadAllBytesAsync(downloaded));

                var (host, secure) = S3StorageService.ParseEndpoint(endpoint);
                var client = new MinioClient().WithEndpoint(host)
                    .WithCredentials(Environment.GetEnvironmentVariable("S3_ACCESS_KEY"), Environment.GetEnvironmentVariable("S3_SECRET_KEY"))
                    .WithSSL(secure).Build();
                var name = key.ObjectName(objectId);

                // (No range read: the service never makes one, and minio-dotnet's GetObject with an offset sends its Range
                // header on the HEAD it makes first, which SeaweedFS answers 206 and the SDK takes for an error, with or
                // without SSE-C. The Go and Python clients check range reads with SSE-C.)

                // Without the key, and with another key: refused
                await Assert.ThrowsAnyAsync<Exception>(() => client.GetObjectAsync(new GetObjectArgs().WithBucket(bucket)
                    .WithObject(name).WithCallbackStream(s => s.CopyTo(Stream.Null))));
                await Assert.ThrowsAnyAsync<Exception>(() => client.GetObjectAsync(new GetObjectArgs().WithBucket(bucket)
                    .WithObject(name).WithServerSideEncryption(new SSEC(new byte[32]))
                    .WithCallbackStream(s => s.CopyTo(Stream.Null))));
                await Assert.ThrowsAnyAsync<Exception>(() => storage.DownloadFileAsync(key with { Key = new byte[32] }, objectId));
                File.Delete(source);
            }
            S3StorageService.RemoveScratch();
        }
    }
}
