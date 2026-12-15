using Microsoft.Extensions.Logging;
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.Http;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Xml;
using System.Xml.Linq;

namespace ILSpyDecompilerService.Services
{
    /// <summary>How the service authenticates to S3 (S3_AUTH).</summary>
    public enum S3AuthMode
    {
        /// <summary>S3_ACCESS_KEY and S3_SECRET_KEY.</summary>
        Static,
        /// <summary>Temporary credentials for the pod's IAM role, from STS with its web identity token (IRSA).</summary>
        Iam,
    }

    public static class S3Auth
    {
        /// <summary>S3_AUTH: "static" (the default when unset or empty) or "iam".</summary>
        public static S3AuthMode ParseMode(string? value)
        {
            var mode = value?.Trim().ToLowerInvariant();
            return mode switch
            {
                null or "" or "static" => S3AuthMode.Static,
                "iam" => S3AuthMode.Iam,
                _ => throw new InvalidOperationException("S3_AUTH must be 'static' or 'iam'"),
            };
        }
    }

    /// <summary>A set of temporary S3 credentials. ToString never shows the secrets.</summary>
    public sealed class SessionCredentials
    {
        public SessionCredentials(string accessKey, string secretKey, string sessionToken, DateTimeOffset expiration)
        {
            AccessKey = accessKey;
            SecretKey = secretKey;
            SessionToken = sessionToken;
            Expiration = expiration;
        }

        public string AccessKey { get; }
        public string SecretKey { get; }
        public string SessionToken { get; }
        public DateTimeOffset Expiration { get; }

        public override string ToString() => $"SessionCredentials(expires {Expiration:O})";
    }

    /// <summary>
    /// A failure to get credentials from STS. Its message never holds the web identity token, the credentials or the
    /// STS response body.
    /// </summary>
    public sealed class StsCredentialsException : Exception
    {
        public StsCredentialsException(string message) : base(message) { }
        public StsCredentialsException(string message, Exception inner) : base(message, inner) { }
    }

    /// <summary>
    /// Credentials for the pod's IAM role (IRSA): AssumeRoleWithWebIdentity at the regional STS endpoint with the token in
    /// AWS_WEB_IDENTITY_TOKEN_FILE, re-read at each refresh. Cached until <see cref="RefreshBefore"/> before they expire;
    /// one refresh runs at a time. STS is reached directly: never through a proxy (neither S3_PROXY_URL nor HTTPS_PROXY),
    /// and never the instance metadata service.
    /// </summary>
    public sealed class WebIdentityCredentialsProvider : IDisposable
    {
        public const string TokenFileVariable = "AWS_WEB_IDENTITY_TOKEN_FILE";
        public const string RoleArnVariable = "AWS_ROLE_ARN";
        public const string RegionVariable = "AWS_REGION";
        public const string RoleSessionName = "nemesis-dotnet-service";

        /// <summary>How long before they expire credentials are replaced.</summary>
        public static readonly TimeSpan RefreshBefore = TimeSpan.FromMinutes(5);

        /// <summary>After a failed refresh while the cached credentials still work, how long they are used before trying again.</summary>
        public static readonly TimeSpan RetryAfterFailure = TimeSpan.FromSeconds(30);

        private static readonly Regex RegionPattern = new("^[a-z0-9]+(-[a-z0-9]+)+$", RegexOptions.CultureInvariant);
        private static readonly Regex ErrorCodePattern = new("^[A-Za-z0-9.]{1,64}$", RegexOptions.CultureInvariant);

        private readonly string _tokenFile;
        private readonly string _roleArn;
        private readonly HttpClient _http;
        private readonly TimeProvider _clock;
        private readonly ILogger _logger;
        private readonly SemaphoreSlim _refreshLock = new(1, 1);
        private volatile SessionCredentials? _cached;
        private DateTimeOffset _retryAt = DateTimeOffset.MinValue;

        public Uri StsEndpoint { get; }

        public WebIdentityCredentialsProvider(string tokenFile, string roleArn, string region, ILogger logger,
            HttpMessageHandler? stsHandler = null, TimeProvider? clock = null)
        {
            _tokenFile = tokenFile;
            _roleArn = roleArn;
            StsEndpoint = StsEndpointFor(region);
            _logger = logger;
            _clock = clock ?? TimeProvider.System;
            _http = new HttpClient(stsHandler ?? CreateStsHandler(), disposeHandler: true)
            {
                Timeout = TimeSpan.FromSeconds(30),
            };
        }

        /// <summary>
        /// The provider for AWS_WEB_IDENTITY_TOKEN_FILE, AWS_ROLE_ARN and AWS_REGION (as an EKS pod with IRSA has them);
        /// an error naming whichever is missing.
        /// </summary>
        public static WebIdentityCredentialsProvider FromEnvironment(Func<string, string?> env, ILogger logger,
            HttpMessageHandler? stsHandler = null, TimeProvider? clock = null)
        {
            var values = new[] { TokenFileVariable, RoleArnVariable, RegionVariable }
                .ToDictionary(name => name, name => env(name)?.Trim());
            var missing = values.Where(v => string.IsNullOrEmpty(v.Value)).Select(v => v.Key).ToList();
            if (missing.Count > 0)
                throw new InvalidOperationException(
                    $"S3_AUTH=iam needs {TokenFileVariable}, {RoleArnVariable} and {RegionVariable} (set by IRSA); missing: {string.Join(", ", missing)}");
            return new WebIdentityCredentialsProvider(values[TokenFileVariable]!, values[RoleArnVariable]!,
                values[RegionVariable]!, logger, stsHandler, clock);
        }

        /// <summary>The regional STS endpoint: https://sts.&lt;region&gt;.amazonaws.com (.com.cn in the China regions).</summary>
        public static Uri StsEndpointFor(string region)
        {
            region = region.Trim();
            if (!RegionPattern.IsMatch(region))
                throw new InvalidOperationException($"{RegionVariable} must be an AWS region such as us-east-1");
            var suffix = region.StartsWith("cn-", StringComparison.Ordinal) ? ".cn" : "";
            return new Uri($"https://sts.{region}.amazonaws.com{suffix}/");
        }

        /// <summary>The handler STS requests go through: direct, ignoring any proxy settings.</summary>
        public static SocketsHttpHandler CreateStsHandler() => new()
        {
            UseProxy = false,
            Proxy = null,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        };

        /// <summary>
        /// Credentials valid for at least <see cref="RefreshBefore"/> (or, when a refresh fails, the cached ones while they
        /// last). Returns the same instance until it is replaced.
        /// </summary>
        public async ValueTask<SessionCredentials> GetCredentialsAsync(CancellationToken cancellationToken = default)
        {
            var cached = _cached;
            if (cached != null && IsFresh(cached))
                return cached;

            await _refreshLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                // Another caller may have refreshed while this one waited
                cached = _cached;
                if (cached != null && IsFresh(cached))
                    return cached;
                var now = _clock.GetUtcNow();
                if (cached != null && now < _retryAt && now < cached.Expiration)
                    return cached;

                try
                {
                    var fresh = await AssumeRoleAsync(cancellationToken).ConfigureAwait(false);
                    _cached = fresh;
                    _logger.LogInformation("Got S3 credentials for the IAM role from STS, valid until {Expiration:O}",
                        fresh.Expiration);
                    return fresh;
                }
                catch (StsCredentialsException e) when (cached != null && _clock.GetUtcNow() < cached.Expiration)
                {
                    _retryAt = _clock.GetUtcNow() + RetryAfterFailure;
                    _logger.LogWarning("Refreshing the S3 credentials failed, using the current ones until {Expiration:O}: {Error}",
                        cached.Expiration, e.Message);
                    return cached;
                }
            }
            finally
            {
                _refreshLock.Release();
            }
        }

        private bool IsFresh(SessionCredentials credentials) => _clock.GetUtcNow() < credentials.Expiration - RefreshBefore;

        private async Task<SessionCredentials> AssumeRoleAsync(CancellationToken cancellationToken)
        {
            string token;
            try
            {
                token = (await File.ReadAllTextAsync(_tokenFile, cancellationToken).ConfigureAwait(false)).Trim();
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                throw new StsCredentialsException($"Cannot read the web identity token file ({TokenFileVariable}): {e.GetType().Name}");
            }
            if (token.Length == 0)
                throw new StsCredentialsException($"The web identity token file ({TokenFileVariable}) is empty");

            using var request = new HttpRequestMessage(HttpMethod.Post, StsEndpoint)
            {
                Content = new FormUrlEncodedContent(new[]
                {
                    new KeyValuePair<string, string>("Action", "AssumeRoleWithWebIdentity"),
                    new KeyValuePair<string, string>("Version", "2011-06-15"),
                    new KeyValuePair<string, string>("RoleArn", _roleArn),
                    new KeyValuePair<string, string>("RoleSessionName", RoleSessionName),
                    new KeyValuePair<string, string>("WebIdentityToken", token),
                }),
            };
            request.Headers.Accept.ParseAdd("application/xml");

            HttpResponseMessage response;
            string body;
            try
            {
                response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
                body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException && !cancellationToken.IsCancellationRequested)
            {
                throw new StsCredentialsException($"STS AssumeRoleWithWebIdentity at {StsEndpoint.Host} failed: {e.GetType().Name}");
            }

            using (response)
            {
                var document = ParseXml(body);
                if (!response.IsSuccessStatusCode)
                {
                    var code = document == null ? null : Element(document.Root, "Error", "Code")?.Value.Trim();
                    var detail = code != null && ErrorCodePattern.IsMatch(code) ? $" ({code})" : "";
                    throw new StsCredentialsException(
                        $"STS AssumeRoleWithWebIdentity at {StsEndpoint.Host} failed: HTTP {(int)response.StatusCode}{detail}");
                }
                if (document == null)
                    throw new StsCredentialsException("STS AssumeRoleWithWebIdentity returned a response that is not XML");

                var credentials = Element(document.Root, "AssumeRoleWithWebIdentityResult", "Credentials");
                var accessKey = Element(credentials, "AccessKeyId")?.Value.Trim();
                var secretKey = Element(credentials, "SecretAccessKey")?.Value.Trim();
                var sessionToken = Element(credentials, "SessionToken")?.Value.Trim();
                var expiration = Element(credentials, "Expiration")?.Value.Trim();
                if (string.IsNullOrEmpty(accessKey) || string.IsNullOrEmpty(secretKey) || string.IsNullOrEmpty(sessionToken)
                    || !DateTimeOffset.TryParse(expiration, CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var expires))
                    throw new StsCredentialsException("STS AssumeRoleWithWebIdentity returned a response without complete credentials");
                return new SessionCredentials(accessKey, secretKey, sessionToken, expires);
            }
        }

        /// <summary>The document, or null when it is not XML. No DTDs, no external resources; the parser's error (which may
        /// quote the body) is dropped.</summary>
        private static XDocument? ParseXml(string body)
        {
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = 1_000_000,
            };
            try
            {
                using var reader = XmlReader.Create(new StringReader(body), settings);
                return XDocument.Load(reader);
            }
            catch (XmlException)
            {
                return null;
            }
        }

        /// <summary>The element at the path of local names below <paramref name="parent"/> (namespaces ignored).</summary>
        private static XElement? Element(XElement? parent, params string[] path)
        {
            foreach (var name in path)
                parent = parent?.Elements().FirstOrDefault(e => e.Name.LocalName == name);
            return parent;
        }

        public void Dispose()
        {
            _http.Dispose();
            _refreshLock.Dispose();
        }
    }
}
