using Microsoft.Extensions.Logging;
using Minio;
using Minio.DataModel.Args;
using System;
using System.IO;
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

        public async Task<string> DownloadFileAsync(string objectId)
        {
            try
            {
                var tempFilePath = Path.GetTempFileName();

                var getObjectArgs = new GetObjectArgs()
                    .WithBucket(_bucketName)
                    .WithObject(objectId)
                    .WithFile(tempFilePath);

                await _minioClient.GetObjectAsync(getObjectArgs);

                _logger.LogInformation($"Downloaded file {objectId} to {tempFilePath}");
                return tempFilePath;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"Failed to download file {objectId}");
                throw;
            }
        }

        public async Task<string> UploadFileAsync(string filePath, string newObjectId)
        {
            try
            {
                var putObjectArgs = new PutObjectArgs()
                    .WithBucket(_bucketName)
                    .WithObject(newObjectId)
                    .WithFileName(filePath)
                    .WithContentType("application/zip");

                await _minioClient.PutObjectAsync(putObjectArgs);

                _logger.LogInformation($"Uploaded file {filePath} as {newObjectId}");
                return newObjectId;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"Failed to upload file {filePath} as {newObjectId}");
                throw;
            }
        }
    }
}
