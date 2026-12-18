using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using ILSpyDecompilerService;
using ILSpyDecompilerService.Services;
using Microsoft.Extensions.Logging.Abstractions;
using Xunit;

namespace ILSpyDecompilerService.Tests
{
    // S3_AUTH: static keys, or the pod's IAM role through STS AssumeRoleWithWebIdentity (IRSA)
    public class S3AuthTests : IDisposable
    {
        private const string Token = "eyJhbGciOiJSUzI1NiJ9.secret-web-identity-token.sig";
        private const string RoleArn = "arn:aws:iam::123456789012:role/nemesis";

        private readonly string _tokenFile = Path.Combine(Path.GetTempPath(), $"nemesis-token-{Guid.NewGuid()}");

        public S3AuthTests() => File.WriteAllText(_tokenFile, Token + "\n");

        public void Dispose() => File.Delete(_tokenFile);

        private sealed class FakeClock : TimeProvider
        {
            public DateTimeOffset Now = new(2026, 12, 15, 12, 0, 0, TimeSpan.Zero);
            public override DateTimeOffset GetUtcNow() => Now;
        }

        private sealed class FakeSts : HttpMessageHandler
        {
            public readonly List<(HttpRequestMessage Request, string Body)> Requests = new();
            public Func<int, HttpResponseMessage>? Respond;
            public FakeClock? Clock;
            public TimeSpan Delay = TimeSpan.Zero;

            protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                var body = await request.Content!.ReadAsStringAsync(cancellationToken);
                int n;
                lock (Requests)
                {
                    Requests.Add((request, body));
                    n = Requests.Count;
                }
                if (Delay > TimeSpan.Zero)
                    await Task.Delay(Delay, cancellationToken);
                return Respond != null ? Respond(n) : Success(n, Clock!.Now.AddHours(1));
            }
        }

        private static HttpResponseMessage Success(int n, DateTimeOffset expiration) => new(HttpStatusCode.OK)
        {
            Content = new StringContent($"""
                <AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
                  <AssumeRoleWithWebIdentityResult>
                    <Credentials>
                      <AccessKeyId>ASIAKEY{n}</AccessKeyId>
                      <SecretAccessKey>secret{n}</SecretAccessKey>
                      <SessionToken>session{n}</SessionToken>
                      <Expiration>{expiration.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}</Expiration>
                    </Credentials>
                  </AssumeRoleWithWebIdentityResult>
                </AssumeRoleWithWebIdentityResponse>
                """),
        };

        private Dictionary<string, string?> IamEnv() => new()
        {
            ["S3_ENDPOINT"] = "https://s3.eu-west-1.amazonaws.com",
            ["S3_BUCKET"] = "files",
            ["S3_REGION"] = "eu-west-1",
            ["S3_AUTH"] = "iam",
            ["AWS_WEB_IDENTITY_TOKEN_FILE"] = _tokenFile,
            ["AWS_ROLE_ARN"] = RoleArn,
            ["AWS_REGION"] = "eu-west-1",
            ["AWS_STS_REGIONAL_ENDPOINTS"] = "regional",
        };

        private static Dictionary<string, string?> StaticEnv() => new()
        {
            ["S3_ENDPOINT"] = "http://seaweedfs:8333",
            ["S3_BUCKET"] = "files",
            ["S3_ACCESS_KEY"] = "a",
            ["S3_SECRET_KEY"] = "b",
        };

        private static S3StorageService Service(Dictionary<string, string?> env, HttpMessageHandler? sts = null, TimeProvider? clock = null)
            => new(NullLogger<S3StorageService>.Instance, name => env.GetValueOrDefault(name), sts, clock);

        private WebIdentityCredentialsProvider Provider(FakeSts sts, FakeClock clock, string region = "eu-west-1")
            => new(_tokenFile, RoleArn, region, NullLogger.Instance, sts, clock);

        [Theory]
        [InlineData(null, S3AuthMode.Static)]
        [InlineData("", S3AuthMode.Static)]
        [InlineData(" ", S3AuthMode.Static)]
        [InlineData("static", S3AuthMode.Static)]
        [InlineData("iam", S3AuthMode.Iam)]
        [InlineData(" IAM ", S3AuthMode.Iam)]
        public void ParsesTheAuthMode(string? value, S3AuthMode mode)
        {
            Assert.Equal(mode, S3Auth.ParseMode(value));
        }

        [Theory]
        [InlineData("irsa")]
        [InlineData("keys")]
        public void RejectsAnUnknownAuthMode(string value)
        {
            var e = Assert.Throws<InvalidOperationException>(() => S3Auth.ParseMode(value));
            Assert.Contains("S3_AUTH", e.Message);
            var env = StaticEnv();
            env["S3_AUTH"] = value;
            Assert.Contains("S3_AUTH", Assert.Throws<InvalidOperationException>(() => Service(env)).Message);
        }

        [Fact]
        public void StaticIsTheDefault()
        {
            Assert.Equal(S3AuthMode.Static, Service(StaticEnv()).AuthMode);
            var env = StaticEnv();
            env["S3_AUTH"] = "static";
            Assert.Equal(S3AuthMode.Static, Service(env).AuthMode);
        }

        [Theory]
        [InlineData("S3_ACCESS_KEY", null)]
        [InlineData("S3_ACCESS_KEY", "")]
        [InlineData("S3_SECRET_KEY", null)]
        [InlineData("S3_SECRET_KEY", "")]
        public void StaticNeedsBothKeys(string name, string? value)
        {
            var env = StaticEnv();
            env[name] = value;
            Assert.Contains(name, Assert.Throws<InvalidOperationException>(() => Service(env)).Message);
        }

        [Theory]
        [InlineData("AWS_WEB_IDENTITY_TOKEN_FILE")]
        [InlineData("AWS_ROLE_ARN")]
        [InlineData("AWS_REGION")]
        public void IamNeedsTheIrsaVariables(string name)
        {
            foreach (var value in new[] { null, "" })
            {
                var env = IamEnv();
                env[name] = value;
                var e = Assert.Throws<InvalidOperationException>(() => Service(env));
                Assert.Contains($"missing: {name}", e.Message);
            }
        }

        [Fact]
        public void IamNeedsNoStaticKeys()
        {
            var service = Service(IamEnv(), new FakeSts { Clock = new FakeClock() });
            Assert.Equal(S3AuthMode.Iam, service.AuthMode);
        }

        [Theory]
        [InlineData("us-east-1", "https://sts.us-east-1.amazonaws.com/")]
        [InlineData("eu-west-1", "https://sts.eu-west-1.amazonaws.com/")]
        [InlineData("cn-north-1", "https://sts.cn-north-1.amazonaws.com.cn/")]
        [InlineData("us-gov-west-1", "https://sts.us-gov-west-1.amazonaws.com/")]
        public void UsesTheRegionalStsEndpoint(string region, string endpoint)
        {
            Assert.Equal(new Uri(endpoint), WebIdentityCredentialsProvider.StsEndpointFor(region));
        }

        [Theory]
        [InlineData("evil.example/x")]
        [InlineData("us-east-1.evil.example")]
        [InlineData("useast1")]
        public void RejectsABadRegion(string region)
        {
            Assert.Contains("AWS_REGION", Assert.Throws<InvalidOperationException>(() => WebIdentityCredentialsProvider.StsEndpointFor(region)).Message);
        }

        [Fact]
        public void StsGoesDirect()
        {
            using var handler = WebIdentityCredentialsProvider.CreateStsHandler();
            Assert.False(handler.UseProxy);
            Assert.Null(handler.Proxy);
        }

        [Fact]
        public async Task SendsTheFormToTheRegionalEndpoint()
        {
            var clock = new FakeClock();
            var sts = new FakeSts { Clock = clock };
            using var provider = Provider(sts, clock);

            var credentials = await provider.GetCredentialsAsync();

            Assert.Equal(("ASIAKEY1", "secret1", "session1"), (credentials.AccessKey, credentials.SecretKey, credentials.SessionToken));
            Assert.Equal(clock.Now.AddHours(1), credentials.Expiration);
            var (request, body) = Assert.Single(sts.Requests);
            Assert.Equal(HttpMethod.Post, request.Method);
            Assert.Equal(new Uri("https://sts.eu-west-1.amazonaws.com/"), request.RequestUri);
            Assert.Equal("", request.RequestUri!.Query);
            Assert.Equal("application/x-www-form-urlencoded", request.Content!.Headers.ContentType!.MediaType);
            Assert.Contains("application/xml", request.Headers.Accept.Select(a => a.MediaType));
            var form = body.Split('&').Select(p => p.Split('=', 2)).ToDictionary(p => p[0], p => Uri.UnescapeDataString(p[1].Replace('+', ' ')));
            Assert.Equal(new Dictionary<string, string>
            {
                ["Action"] = "AssumeRoleWithWebIdentity",
                ["Version"] = "2011-06-15",
                ["RoleArn"] = RoleArn,
                ["RoleSessionName"] = WebIdentityCredentialsProvider.RoleSessionName,
                ["WebIdentityToken"] = Token,
            }, form);
            Assert.DoesNotContain(Token, credentials.ToString());
            Assert.DoesNotContain("secret1", credentials.ToString());
        }

        [Fact]
        public async Task CachesUntilNearExpiryThenRereadsTheToken()
        {
            var clock = new FakeClock();
            var sts = new FakeSts { Clock = clock };
            using var provider = Provider(sts, clock);

            var first = await provider.GetCredentialsAsync();
            clock.Now += TimeSpan.FromMinutes(54);
            Assert.Same(first, await provider.GetCredentialsAsync());
            Assert.Single(sts.Requests);

            // The kubelet rotated the token; within five minutes of expiry the credentials are replaced with the new one
            File.WriteAllText(_tokenFile, "rotated-token");
            clock.Now += TimeSpan.FromMinutes(1) + TimeSpan.FromSeconds(1);
            var second = await provider.GetCredentialsAsync();
            Assert.NotSame(first, second);
            Assert.Equal("ASIAKEY2", second.AccessKey);
            Assert.Equal(2, sts.Requests.Count);
            Assert.Contains("WebIdentityToken=rotated-token", sts.Requests[1].Body);
        }

        [Fact]
        public async Task ConcurrentCallersShareOneRefresh()
        {
            var clock = new FakeClock();
            var sts = new FakeSts { Clock = clock, Delay = TimeSpan.FromMilliseconds(200) };
            using var provider = Provider(sts, clock);

            var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => provider.GetCredentialsAsync().AsTask()));

            Assert.Single(sts.Requests);
            Assert.All(results, r => Assert.Same(results[0], r));
        }

        [Fact]
        public async Task AnStsErrorDoesNotLeakTheToken()
        {
            var clock = new FakeClock();
            var sts = new FakeSts
            {
                Respond = _ => new HttpResponseMessage(HttpStatusCode.BadRequest)
                {
                    Content = new StringContent($"""
                        <ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
                          <Error><Type>Sender</Type><Code>InvalidIdentityToken</Code><Message>Bad token {Token}</Message></Error>
                        </ErrorResponse>
                        """),
                },
            };
            using var provider = Provider(sts, clock);

            var e = await Assert.ThrowsAsync<StsCredentialsException>(() => provider.GetCredentialsAsync().AsTask());

            Assert.Contains("HTTP 400", e.Message);
            Assert.Contains("InvalidIdentityToken", e.Message);
            for (Exception? x = e; x != null; x = x.InnerException)
                Assert.DoesNotContain("secret-web-identity-token", x.ToString());
        }

        [Theory]
        [InlineData("not xml at all secret-web-identity-token")]
        [InlineData("<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]><x>&e;</x>")]
        [InlineData("<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>secret-web-identity-token</AccessKeyId></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>")]
        public async Task ABadResponseIsRefusedWithoutQuotingIt(string body)
        {
            var clock = new FakeClock();
            var sts = new FakeSts { Respond = _ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) } };
            using var provider = Provider(sts, clock);

            var e = await Assert.ThrowsAsync<StsCredentialsException>(() => provider.GetCredentialsAsync().AsTask());

            Assert.DoesNotContain("secret-web-identity-token", e.ToString());
            Assert.DoesNotContain("passwd", e.ToString());
        }

        [Fact]
        public async Task AFailedRefreshKeepsTheCurrentCredentialsWhileTheyLast()
        {
            var clock = new FakeClock();
            var fail = false;
            var sts = new FakeSts { Clock = clock };
            sts.Respond = n => fail ? new HttpResponseMessage(HttpStatusCode.ServiceUnavailable) : Success(n, clock.Now.AddHours(1));
            using var provider = Provider(sts, clock);

            var first = await provider.GetCredentialsAsync();
            fail = true;
            clock.Now += TimeSpan.FromMinutes(56);
            Assert.Same(first, await provider.GetCredentialsAsync());
            // Not retried at once
            Assert.Same(first, await provider.GetCredentialsAsync());
            Assert.Equal(2, sts.Requests.Count);

            // Expired: the error
            clock.Now += TimeSpan.FromMinutes(5);
            await Assert.ThrowsAsync<StsCredentialsException>(() => provider.GetCredentialsAsync().AsTask());
        }

        [Fact]
        public async Task AMissingTokenFileIsAClearError()
        {
            var clock = new FakeClock();
            var sts = new FakeSts { Clock = clock };
            using var provider = Provider(sts, clock);
            File.Delete(_tokenFile);

            var e = await Assert.ThrowsAsync<StsCredentialsException>(() => provider.GetCredentialsAsync().AsTask());

            Assert.Contains("AWS_WEB_IDENTITY_TOKEN_FILE", e.Message);
            Assert.Empty(sts.Requests);
        }

        [Fact]
        public async Task TheS3ClientFollowsTheCredentials()
        {
            var clock = new FakeClock();
            var sts = new FakeSts { Clock = clock };
            var service = Service(IamEnv(), sts, clock);

            var first = await service.ClientAsync();
            Assert.Same(first, await service.ClientAsync());
            Assert.Equal(("ASIAKEY1", "secret1", "session1"), (first.Config.AccessKey, first.Config.SecretKey, first.Config.SessionToken));

            clock.Now += TimeSpan.FromMinutes(56);
            var second = await service.ClientAsync();
            Assert.NotSame(first, second);
            Assert.Equal(("ASIAKEY2", "secret2", "session2"), (second.Config.AccessKey, second.Config.SecretKey, second.Config.SessionToken));
            // The replaced client keeps its own credentials for the requests still running on it
            Assert.Equal("session1", first.Config.SessionToken);
        }
    }
}
