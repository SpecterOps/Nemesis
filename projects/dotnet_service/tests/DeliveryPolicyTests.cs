using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Dapr.Client;
using ILSpyDecompilerService;
using ILSpyDecompilerService.Controllers;
using ILSpyDecompilerService.Models;
using ILSpyDecompilerService.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Minio.Exceptions;
using Xunit;

namespace ILSpyDecompilerService.Tests
{
    public class DeliveryPolicyTests
    {
        [Theory]
        // Reference values from Python: uuid.uuid5(UUID("6f1c9f5e-3c0a-4d7e-9a51-2b7d0c1e8f42"), name)
        [InlineData("00000000-0000-0000-0000-000000000001", "b853a6ed-95ff-5ecb-a7c1-3af1d783b67f")]
        [InlineData("abc", "e8c2977a-102c-5745-97c4-93ddacce0912")]
        public void DecompilationObjectId_IsAStandardUuid5(string objectId, string expected)
        {
            Assert.Equal(expected, DeliveryPolicy.DecompilationObjectId(objectId));
        }

        [Fact]
        public void DecompilationObjectId_IsStablePerObjectAndDistinctAcrossObjects()
        {
            var a = DeliveryPolicy.DecompilationObjectId("obj-a");
            Assert.Equal(a, DeliveryPolicy.DecompilationObjectId("obj-a"));
            Assert.NotEqual(a, DeliveryPolicy.DecompilationObjectId("obj-b"));
            Assert.NotEqual("obj-a", a);
        }

        [Fact]
        public void MissingObjectOrBucketIsPermanent()
        {
            Assert.True(DeliveryPolicy.IsPermanent(new NoObjectKeyException()));
            Assert.True(DeliveryPolicy.IsPermanent(new ProjectClosedException()));
            Assert.False(DeliveryPolicy.IsPermanent(new KeyServiceException("down")));
            Assert.True(DeliveryPolicy.IsPermanent(new ObjectNotFoundException("x")));
            Assert.True(DeliveryPolicy.IsPermanent(new BucketNotFoundException("b", "x")));
            Assert.True(DeliveryPolicy.IsPermanent(new InvalidOperationException("wrapped", new ObjectNotFoundException("x"))));
        }

        [Fact]
        public void OtherErrorsAreTransient()
        {
            Assert.False(DeliveryPolicy.IsPermanent(new HttpRequestException("connection refused")));
            Assert.False(DeliveryPolicy.IsPermanent(new ConnectionException("down")));
            Assert.False(DeliveryPolicy.IsPermanent(new TimeoutException()));
        }
    }

    /// <summary>The controller against a fake S3 endpoint that answers every request with one status.</summary>
    public class DecompilerControllerTests : IDisposable
    {
        private readonly HttpListener _listener = new();
        private readonly int _status;

        private static int FreePort()
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            var port = ((IPEndPoint)l.LocalEndpoint).Port;
            l.Stop();
            return port;
        }

        private DecompilerControllerTests(int status)
        {
            _status = status;
        }

        private string Start()
        {
            var port = FreePort();
            _listener.Prefixes.Add($"http://127.0.0.1:{port}/");
            _listener.Start();
            _ = Task.Run(async () =>
            {
                while (_listener.IsListening)
                {
                    HttpListenerContext ctx;
                    try { ctx = await _listener.GetContextAsync(); } catch { return; }
                    ctx.Response.StatusCode = _status;
                    if (_status == 404 && ctx.Request.HttpMethod != "HEAD")
                    {
                        var body = Encoding.UTF8.GetBytes(
                            "<Error><Code>NoSuchKey</Code><Message>The specified key does not exist.</Message></Error>");
                        ctx.Response.ContentType = "application/xml";
                        ctx.Response.OutputStream.Write(body);
                    }
                    ctx.Response.Close();
                }
            });
            return $"http://127.0.0.1:{port}";
        }

        private const string ProjectId = "0b9c1c7e-6a59-4c4b-9d4e-3a3f1d2b7c11";

        public DecompilerControllerTests() : this(404) { }

        public void Dispose() => _listener.Close();

        /// <summary>Answers every project with a key, or throws <see cref="Error"/>.</summary>
        internal sealed class FakeKeys : IObjectKeySource
        {
            public Exception? Error { get; init; }
            public List<Guid> Requested { get; } = new();
            public Task<ObjectKey> GetAsync(Guid projectId, bool write, CancellationToken cancellationToken = default)
            {
                Requested.Add(projectId);
                if (Error != null)
                    return Task.FromException<ObjectKey>(Error);
                return Task.FromResult(new ObjectKey(projectId.ToString(), new byte[32], true));
            }
        }

        private static DecompilerController Controller(string s3Endpoint, IObjectKeySource? keys = null)
        {
            Environment.SetEnvironmentVariable("S3_ENDPOINT", s3Endpoint);
            Environment.SetEnvironmentVariable("S3_ACCESS_KEY", "a");
            Environment.SetEnvironmentVariable("S3_SECRET_KEY", "b");
            Environment.SetEnvironmentVariable("S3_BUCKET", "files");
            var config = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>()).Build();
            return new DecompilerController(
                NullLogger<DecompilerController>.Instance,
                new DaprClientBuilder().Build(),
                new S3StorageService(NullLogger<S3StorageService>.Instance),
                keys ?? new FakeKeys(),
                new DecompilerEngine(NullLogger<DecompilerEngine>.Instance),
                new AssemblyAnalysisService(NullLogger<AssemblyAnalysisService>.Instance),
                config);
        }

        private static void AssertDropped(IActionResult result)
        {
            var ok = Assert.IsType<OkObjectResult>(result);
            Assert.Same(DeliveryPolicy.Drop, ok.Value);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        public async Task MissingObjectIdIsDropped(string? objectId)
        {
            var result = await Controller("http://127.0.0.1:1").ProcessDecompilationRequest(new InputMessage { ObjectId = objectId, ProjectId = ProjectId });
            AssertDropped(result);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData("alpha")]
        [InlineData("0b9c1c7e-6a59")]
        public async Task MissingOrMalformedProjectIdIsDropped(string? projectId)
        {
            var keys = new FakeKeys();
            var result = await Controller("http://127.0.0.1:1", keys).ProcessDecompilationRequest(new InputMessage { ObjectId = "x", ProjectId = projectId });
            AssertDropped(result);
            Assert.Empty(keys.Requested);
        }

        [Fact]
        public async Task TheKeyIsAskedForByTheMessagesProjectId()
        {
            var keys = new FakeKeys { Error = new NoObjectKeyException() };
            await Controller("http://127.0.0.1:1", keys)
                .ProcessDecompilationRequest(new InputMessage { ObjectId = "x", ProjectId = ProjectId.ToUpperInvariant() });
            Assert.Equal(new[] { Guid.Parse(ProjectId) }, keys.Requested);
        }

        [Fact]
        public void InputMessageReadsProjectId()
        {
            var message = Newtonsoft.Json.JsonConvert.DeserializeObject<InputMessage>(
                $"{{\"object_id\":\"x\",\"project_id\":\"{ProjectId}\",\"file_name\":\"a.dll\"}}");
            Assert.Equal(ProjectId, message!.ProjectId);
        }

        [Fact]
        public async Task ClosedOrExpungedProjectIsDropped()
        {
            foreach (var error in new Exception[] { new NoObjectKeyException(), new ProjectClosedException() })
            {
                var result = await Controller("http://127.0.0.1:1", new FakeKeys { Error = error })
                    .ProcessDecompilationRequest(new InputMessage { ObjectId = "x", ProjectId = ProjectId });
                AssertDropped(result);
            }
        }

        [Fact]
        public async Task KeyServiceOutageIsRetried()
        {
            var result = await Controller("http://127.0.0.1:1", new FakeKeys { Error = new KeyServiceException("down") })
                .ProcessDecompilationRequest(new InputMessage { ObjectId = "x", ProjectId = ProjectId });
            Assert.Equal(500, Assert.IsType<ObjectResult>(result).StatusCode);
        }

        [Fact]
        public async Task DeletedObjectIsDropped()
        {
            var result = await Controller(Start()).ProcessDecompilationRequest(new InputMessage { ObjectId = "gone", ProjectId = ProjectId });
            AssertDropped(result);
        }

        [Fact]
        public async Task StorageOutageIsRetried()
        {
            using var failing = new FailingS3();
            var result = await Controller(failing.Endpoint).ProcessDecompilationRequest(new InputMessage { ObjectId = "x", ProjectId = ProjectId });
            var error = Assert.IsType<ObjectResult>(result);
            Assert.Equal(500, error.StatusCode);
        }

        /// <summary>An S3 endpoint that accepts connections and immediately closes them.</summary>
        private sealed class FailingS3 : IDisposable
        {
            private readonly TcpListener _tcp = new(IPAddress.Loopback, 0);
            private readonly CancellationTokenSource _cts = new();
            public string Endpoint { get; }

            public FailingS3()
            {
                _tcp.Start();
                Endpoint = $"http://127.0.0.1:{((IPEndPoint)_tcp.LocalEndpoint).Port}";
                _ = Task.Run(async () =>
                {
                    while (!_cts.IsCancellationRequested)
                    {
                        try { (await _tcp.AcceptTcpClientAsync(_cts.Token)).Close(); } catch { return; }
                    }
                });
            }

            public void Dispose()
            {
                _cts.Cancel();
                _tcp.Stop();
            }
        }
    }
}
