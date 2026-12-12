using System;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http;
using System.Net.Http.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace ILSpyDecompilerService.Services
{
    /// <summary>
    /// A project's object key. Every stored object is kept under &lt;project id&gt;/&lt;object id&gt; and encrypted by the
    /// object store with its project's own 256-bit key (S3 SSE-C).
    /// </summary>
    public sealed record ObjectKey(string ProjectId, byte[] Key, bool Active)
    {
        /// <summary>The bucket key of an object of this key's project.</summary>
        public string ObjectName(string objectId) => $"{ProjectId}/{objectId}";

        /// <summary>Never shows the key itself.</summary>
        public override string ToString() => $"ObjectKey {{ ProjectId = {ProjectId} }}";
    }

    /// <summary>The project doesn't exist, never stored an object, or was expunged with its key (permanent).</summary>
    public sealed class NoObjectKeyException : Exception
    {
        public NoObjectKeyException() : base("the project has no object key") { }
    }

    /// <summary>The project is being expunged: it takes no new data (permanent).</summary>
    public sealed class ProjectClosedException : Exception
    {
        public ProjectClosedException() : base("the project takes no new data") { }
    }

    /// <summary>The key service could not be reached or gave an unusable answer (worth retrying).</summary>
    public sealed class KeyServiceException : Exception
    {
        public KeyServiceException(string message, Exception? inner = null) : base(message, inner) { }
    }

    public interface IObjectKeySource
    {
        /// <summary>
        /// The project's key. write: for an upload, which creates the key if the project has none and is refused
        /// (ProjectClosedException) once the project has been claimed for expunging.
        /// </summary>
        Task<ObjectKey> GetAsync(Guid projectId, bool write, CancellationToken cancellationToken = default);
    }

    /// <summary>
    /// Gets keys from web-api (POST /internal/object-keys) through this service's Dapr sidecar, and caches each for
    /// <see cref="CacheDuration"/>. Only web-api can unwrap the keys (common/object_keys.py is the other side).
    /// </summary>
    public sealed class DaprObjectKeySource : IObjectKeySource
    {
        public static readonly TimeSpan CacheDuration = TimeSpan.FromSeconds(60);
        public const int KeyBytes = 32;

        private readonly HttpClient _http;
        private readonly Uri _url;
        private readonly string? _token;
        private readonly Func<DateTime> _now;
        private readonly ConcurrentDictionary<Guid, (ObjectKey Key, DateTime Expires)> _cache = new();

        public DaprObjectKeySource(HttpClient http, string daprHttpPort, string? daprApiToken, Func<DateTime>? now = null)
        {
            _http = http;
            _url = new Uri($"http://localhost:{daprHttpPort}/v1.0/invoke/web-api/method/internal/object-keys");
            _token = string.IsNullOrEmpty(daprApiToken) ? null : daprApiToken;
            _now = now ?? (() => DateTime.UtcNow);
        }

        /// <summary>From DAPR_HTTP_PORT and DAPR_API_TOKEN; never through a proxy (the sidecar is local).</summary>
        public static DaprObjectKeySource FromEnvironment()
        {
            var http = new HttpClient(new HttpClientHandler { UseProxy = false }) { Timeout = TimeSpan.FromSeconds(30) };
            return new DaprObjectKeySource(http, Environment.GetEnvironmentVariable("DAPR_HTTP_PORT") ?? "3500",
                Environment.GetEnvironmentVariable("DAPR_API_TOKEN"));
        }

        public async Task<ObjectKey> GetAsync(Guid projectId, bool write, CancellationToken cancellationToken = default)
        {
            if (projectId == Guid.Empty)
                throw new NoObjectKeyException();
            if (!_cache.TryGetValue(projectId, out var cached) || _now() >= cached.Expires)
            {
                cached = (await FetchAsync(projectId, write, cancellationToken).ConfigureAwait(false), _now() + CacheDuration);
                _cache[projectId] = cached;
            }
            if (write && !cached.Key.Active)
                throw new ProjectClosedException();
            return cached.Key;
        }

        private sealed class KeyRequest
        {
            [JsonPropertyName("project_id")] public Guid ProjectId { get; init; }
            [JsonPropertyName("write")] public bool Write { get; init; }
        }

        private sealed class KeyResponse
        {
            [JsonPropertyName("project_id")] public string? ProjectId { get; set; }
            [JsonPropertyName("key")] public string? Key { get; set; }
            [JsonPropertyName("active")] public bool Active { get; set; }
        }

        private async Task<ObjectKey> FetchAsync(Guid projectId, bool write, CancellationToken cancellationToken)
        {
            using var request = new HttpRequestMessage(HttpMethod.Post, _url)
            {
                Content = JsonContent.Create(new KeyRequest { ProjectId = projectId, Write = write }),
            };
            if (_token != null)
                request.Headers.Add("dapr-api-token", _token);
            HttpResponseMessage response;
            try
            {
                response = await _http.SendAsync(request, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (e is HttpRequestException or TaskCanceledException)
            {
                throw new KeyServiceException("the key service can't be reached", e);
            }
            using (response)
            {
                switch (response.StatusCode)
                {
                    case HttpStatusCode.OK:
                        break;
                    case HttpStatusCode.NotFound:
                        throw new NoObjectKeyException();
                    case HttpStatusCode.Conflict:
                        throw new ProjectClosedException();
                    default:
                        throw new KeyServiceException($"the key service answered {(int)response.StatusCode}");
                }
                KeyResponse? body;
                try
                {
                    body = await response.Content.ReadFromJsonAsync<KeyResponse>(cancellationToken).ConfigureAwait(false);
                }
                catch (Exception e) when (e is System.Text.Json.JsonException or NotSupportedException)
                {
                    throw new KeyServiceException("the key service's answer can't be read", e);
                }
                if (body == null || !Guid.TryParse(body.ProjectId, out var answered) || body.Key == null)
                    throw new KeyServiceException("the key service's answer can't be read");
                if (answered != projectId)
                    throw new KeyServiceException("the key service answered for another project");
                byte[] key;
                try { key = Convert.FromBase64String(body.Key); }
                catch (FormatException e) { throw new KeyServiceException("the key service's answer has no key", e); }
                if (key.Length != KeyBytes)
                    throw new KeyServiceException("the key service's answer has no 32-byte key");
                return new ObjectKey(projectId.ToString(), key, body.Active);
            }
        }
    }
}
