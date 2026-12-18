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
using System.Net.Http;
using System.Threading.Tasks;

namespace ILSpyDecompilerService
{
    public class S3StorageService
    {
        private readonly ILogger<S3StorageService> _logger;
        private readonly string _bucketName;
        private readonly string _host;
        private readonly bool _secure;
        private readonly string? _region;
        private readonly WebProxy? _proxy;

        // S3_AUTH=static: one client for the service's life
        private readonly IMinioClient? _staticClient;

        // S3_AUTH=iam: a client per set of temporary credentials. Minio 7.0.0 cannot refresh a session token in a built
        // client (its credentials-provider path updates only the access and secret key, on shared mutable state), so each
        // set gets its own client, all sharing one connection pool (and the S3_PROXY_URL proxy).
        private readonly WebIdentityCredentialsProvider? _webIdentity;
        private readonly HttpMessageHandler? _iamS3Handler;
        private volatile CredentialedClient? _iamClient;

        private sealed record CredentialedClient(SessionCredentials Credentials, IMinioClient Client);

        public S3StorageService(ILogger<S3StorageService> logger)
            : this(logger, Environment.GetEnvironmentVariable)
        {
        }

        /// <summary>The service configured from <paramref name="env"/>; STS is reached through
        /// <paramref name="stsHandler"/> when given (tests).</summary>
        public S3StorageService(ILogger<S3StorageService> logger, Func<string, string?> env,
            HttpMessageHandler? stsHandler = null, TimeProvider? clock = null)
        {
            _logger = logger;

            var endpoint = env("S3_ENDPOINT") ?? throw new InvalidOperationException("S3_ENDPOINT environment variable is required");
            _bucketName = env("S3_BUCKET") ?? throw new InvalidOperationException("S3_BUCKET environment variable is required");
            var mode = S3Auth.ParseMode(env("S3_AUTH"));

            (_host, _secure) = ParseEndpoint(endpoint);
            // The signing region (AWS: the bucket's region)
            var region = env("S3_REGION");
            _region = string.IsNullOrWhiteSpace(region) ? null : region.Trim();
            // An external store is reached through the egress proxy's storage listener (set by the start scripts)
            _proxy = StorageProxy(env("S3_PROXY_URL"));

            if (mode == S3AuthMode.Static)
            {
                var accessKey = env("S3_ACCESS_KEY");
                var secretKey = env("S3_SECRET_KEY");
                if (string.IsNullOrEmpty(accessKey))
                    throw new InvalidOperationException("S3_ACCESS_KEY environment variable is required (S3_AUTH=static)");
                if (string.IsNullOrEmpty(secretKey))
                    throw new InvalidOperationException("S3_SECRET_KEY environment variable is required (S3_AUTH=static)");
                var builder = NewClientBuilder().WithCredentials(accessKey, secretKey);
                if (_proxy != null)
                    builder = builder.WithProxy(_proxy);
                _staticClient = builder.Build();
            }
            else
            {
                _webIdentity = WebIdentityCredentialsProvider.FromEnvironment(env, logger, stsHandler, clock);
                // The same handler Minio would make for itself: the proxy when S3_PROXY_URL is set
                _iamS3Handler = _proxy != null ? new HttpClientHandler { Proxy = _proxy } : new HttpClientHandler();
                _logger.LogInformation("S3 authenticates with the IAM role in AWS_ROLE_ARN (STS at {StsHost})",
                    _webIdentity.StsEndpoint.Host);
            }
        }

        public S3AuthMode AuthMode => _webIdentity == null ? S3AuthMode.Static : S3AuthMode.Iam;

        private IMinioClient NewClientBuilder()
        {
            var builder = new MinioClient().WithEndpoint(_host).WithSSL(_secure);
            if (_region != null)
                builder = builder.WithRegion(_region);
            return builder;
        }

        /// <summary>The client to make the next request with: with S3_AUTH=iam, one holding current credentials.</summary>
        public async ValueTask<IMinioClient> ClientAsync()
        {
            if (_staticClient != null)
                return _staticClient;

            var credentials = await _webIdentity!.GetCredentialsAsync();
            var current = _iamClient;
            if (current != null && ReferenceEquals(current.Credentials, credentials))
                return current.Client;

            // Minio's Build sets the HttpClient's timeout and headers, so each client gets a new HttpClient on the shared
            // handler. Replaced clients are not disposed: requests may still be running on them.
            var client = NewClientBuilder()
                .WithCredentials(credentials.AccessKey, credentials.SecretKey)
                .WithSessionToken(credentials.SessionToken)
                .WithHttpClient(new HttpClient(_iamS3Handler!, disposeHandler: false))
                .Build();
            _iamClient = new CredentialedClient(credentials, client);
            return client;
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

                await (await ClientAsync()).GetObjectAsync(getObjectArgs);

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

                await (await ClientAsync()).PutObjectAsync(putObjectArgs);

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
