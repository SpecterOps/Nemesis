using Microsoft.Extensions.Logging;
using Minio;
using Minio.DataModel.Args;
using Minio.DataModel.Encryption;
using ILSpyDecompilerService.Services;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Threading.Tasks;

namespace ILSpyDecompilerService
{
    public class S3StorageService
    {
        private readonly IMinioClient _minioClient;
        private readonly ILogger<S3StorageService> _logger;
        private readonly string _bucketName;

        public S3StorageService(ILogger<S3StorageService> logger)
        {
            _logger = logger;

            var endpoint = Environment.GetEnvironmentVariable("S3_ENDPOINT") ?? throw new InvalidOperationException("S3_ENDPOINT environment variable is required");
            var accessKey = Environment.GetEnvironmentVariable("S3_ACCESS_KEY") ?? throw new InvalidOperationException("S3_ACCESS_KEY environment variable is required");
            var secretKey = Environment.GetEnvironmentVariable("S3_SECRET_KEY") ?? throw new InvalidOperationException("S3_SECRET_KEY environment variable is required");
            _bucketName = Environment.GetEnvironmentVariable("S3_BUCKET") ?? throw new InvalidOperationException("S3_BUCKET environment variable is required");

            var (host, secure) = ParseEndpoint(endpoint);
            var builder = new MinioClient()
                .WithEndpoint(host)
                .WithCredentials(accessKey, secretKey)
                .WithSSL(secure);
            // The signing region (AWS: the bucket's region)
            var region = Environment.GetEnvironmentVariable("S3_REGION");
            if (!string.IsNullOrWhiteSpace(region))
                builder = builder.WithRegion(region.Trim());
            // An external store is reached through the egress proxy's storage listener (set by the start scripts)
            var proxy = StorageProxy(Environment.GetEnvironmentVariable("S3_PROXY_URL"));
            if (proxy != null)
                builder = builder.WithProxy(proxy);
            _minioClient = builder.Build();
        }

        /// <summary>S3_ENDPOINT (an http:// or https:// URL with a host and optional port) as the host[:port] the client
        /// takes and whether it uses TLS.</summary>
        public static (string Host, bool Secure) ParseEndpoint(string endpoint)
        {
            if (!Uri.TryCreate(endpoint.Trim(), UriKind.Absolute, out var uri)
                || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps)
                || string.IsNullOrEmpty(uri.Host)
                || (uri.AbsolutePath != "/" && uri.AbsolutePath != "")
                || !string.IsNullOrEmpty(uri.Query))
                throw new InvalidOperationException(
                    $"S3_ENDPOINT '{endpoint}' must be an http:// or https:// URL with a host and optional port");
            return (uri.IsDefaultPort ? uri.Host : $"{uri.Host}:{uri.Port}", uri.Scheme == Uri.UriSchemeHttps);
        }

        /// <summary>The proxy for S3_PROXY_URL (http://user:password@host:port), or null to connect directly.</summary>
        public static WebProxy? StorageProxy(string? proxyUrl)
        {
            if (string.IsNullOrWhiteSpace(proxyUrl))
                return null;
            if (!Uri.TryCreate(proxyUrl.Trim(), UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttp
                || string.IsNullOrEmpty(uri.Host))
                throw new InvalidOperationException("S3_PROXY_URL must be empty or an http:// proxy URL");
            var proxy = new WebProxy(new Uri($"http://{uri.Host}:{uri.Port}")) { BypassProxyOnLocal = false };
            if (!string.IsNullOrEmpty(uri.UserInfo))
            {
                var parts = uri.UserInfo.Split(':', 2);
                proxy.Credentials = new NetworkCredential(
                    Uri.UnescapeDataString(parts[0]), parts.Length > 1 ? Uri.UnescapeDataString(parts[1]) : "");
            }
            return proxy;
        }

        /// <summary>
        /// Downloads go under &lt;ScratchRoot&gt;/&lt;project id&gt;/, so expunging a project can find what is left of it.
        /// Removed at startup (RemoveScratch): anything in it was left by a crash.
        /// </summary>
        public static string ScratchRoot { get; set; } = "/tmp/nemesis";

        /// <summary>Deletes the scratch root and everything in it.</summary>
        public static void RemoveScratch()
        {
            if (Directory.Exists(ScratchRoot))
                Directory.Delete(ScratchRoot, recursive: true);
        }

        /// <summary>The project's scratch directory (owner-only), created if needed.</summary>
        public static string ProjectScratchDir(ObjectKey key)
        {
            var dir = Path.Combine(ScratchRoot, key.ProjectId);
            if (!Directory.Exists(dir))
            {
                if (OperatingSystem.IsWindows())
                    Directory.CreateDirectory(dir);
                else
                    Directory.CreateDirectory(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            }
            return dir;
        }

        private static readonly object ScratchLock = new();
        private static readonly Dictionary<string, int> ScratchUsers = new();

        /// <summary>
        /// Marks a request as using the project's scratch directory (creating it). Pair with
        /// <see cref="ReleaseProjectScratch"/>, which removes the directory once no request uses it and it is empty:
        /// no directory named after a project outlives the project's last file.
        /// </summary>
        public static string AcquireProjectScratch(ObjectKey key)
        {
            lock (ScratchLock)
            {
                ScratchUsers[key.ProjectId] = ScratchUsers.GetValueOrDefault(key.ProjectId) + 1;
                return ProjectScratchDir(key);
            }
        }

        /// <summary>The end of a request's use of the project's scratch directory (see AcquireProjectScratch).</summary>
        public static void ReleaseProjectScratch(ObjectKey key)
        {
            lock (ScratchLock)
            {
                var users = ScratchUsers.GetValueOrDefault(key.ProjectId) - 1;
                if (users > 0)
                {
                    ScratchUsers[key.ProjectId] = users;
                    return;
                }
                ScratchUsers.Remove(key.ProjectId);
                var dir = Path.Combine(ScratchRoot, key.ProjectId);
                try
                {
                    if (Directory.Exists(dir) && !Directory.EnumerateFileSystemEntries(dir).Any())
                        Directory.Delete(dir);
                }
                catch (IOException) { }  // something appeared in it: startup or the next request cleans up
            }
        }

        /// <summary>
        /// Downloads object <paramref name="objectId"/> of the key's project (stored under &lt;project id&gt;/&lt;object id&gt;,
        /// encrypted with the project's key: SSE-C) to a new file in the project's scratch directory.
        /// </summary>
        public async Task<string> DownloadFileAsync(ObjectKey key, string objectId)
        {
            var tempFilePath = Path.Combine(ProjectScratchDir(key), $"{Guid.NewGuid()}.download");
            try
            {
                var getObjectArgs = new GetObjectArgs()
                    .WithBucket(_bucketName)
                    .WithObject(key.ObjectName(objectId))
                    .WithServerSideEncryption(new SSEC(key.Key))
                    .WithFile(tempFilePath);

                await _minioClient.GetObjectAsync(getObjectArgs);

                _logger.LogInformation("Downloaded object {ObjectId} of project {ProjectId}", objectId, key.ProjectId);
                return tempFilePath;
            }
            catch (Exception ex)
            {
                if (File.Exists(tempFilePath))
                    File.Delete(tempFilePath);
                _logger.LogError("Failed to download object {ObjectId} of project {ProjectId}: {ErrorType}", objectId,
                    key.ProjectId, ex.GetType().Name);
                throw;
            }
        }

        /// <summary>Stores the file as object <paramref name="newObjectId"/> of the key's project, encrypted with its key.</summary>
        public async Task<string> UploadFileAsync(ObjectKey key, string filePath, string newObjectId)
        {
            try
            {
                var putObjectArgs = new PutObjectArgs()
                    .WithBucket(_bucketName)
                    .WithObject(key.ObjectName(newObjectId))
                    .WithServerSideEncryption(new SSEC(key.Key))
                    .WithFileName(filePath)
                    .WithContentType("application/zip");

                await _minioClient.PutObjectAsync(putObjectArgs);

                _logger.LogInformation("Uploaded object {ObjectId} of project {ProjectId}", newObjectId, key.ProjectId);
                return newObjectId;
            }
            catch (Exception ex)
            {
                _logger.LogError("Failed to upload object {ObjectId} of project {ProjectId}: {ErrorType}", newObjectId,
                    key.ProjectId, ex.GetType().Name);
                throw;
            }
        }
    }
}
