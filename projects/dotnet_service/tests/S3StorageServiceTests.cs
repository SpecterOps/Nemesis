using System;
using System.Net;
using ILSpyDecompilerService;
using Xunit;

namespace ILSpyDecompilerService.Tests
{
    // S3_ENDPOINT parsing and the storage proxy (S3_PROXY_URL) of the S3 client
    public class S3StorageServiceTests
    {
        [Theory]
        [InlineData("http://seaweedfs:8333", "seaweedfs:8333", false)]
        [InlineData("https://s3.us-east-1.amazonaws.com", "s3.us-east-1.amazonaws.com", true)]
        [InlineData("https://minio.corp.example:9443/", "minio.corp.example:9443", true)]
        [InlineData(" http://10.0.0.5:9000 ", "10.0.0.5:9000", false)]
        public void ParsesEndpoints(string endpoint, string host, bool secure)
        {
            Assert.Equal((host, secure), S3StorageService.ParseEndpoint(endpoint));
        }

        [Theory]
        [InlineData("seaweedfs:8333")]
        [InlineData("ftp://host")]
        [InlineData("https://host/bucket")]
        [InlineData("https://host?x=1")]
        public void RejectsBadEndpoints(string endpoint)
        {
            var e = Assert.Throws<InvalidOperationException>(() => S3StorageService.ParseEndpoint(endpoint));
            Assert.Contains("S3_ENDPOINT", e.Message);
        }

        [Fact]
        public void NoProxyWithoutAUrl()
        {
            Assert.Null(S3StorageService.StorageProxy(null));
            Assert.Null(S3StorageService.StorageProxy(" "));
        }

        [Fact]
        public void ProxyCarriesTheStorageCredentials()
        {
            var proxy = S3StorageService.StorageProxy("http://storage:p%40ss%3Aword@egress-proxy:3129")!;
            Assert.Equal(new Uri("http://egress-proxy:3129"), proxy.Address);
            var credential = proxy.Credentials!.GetCredential(proxy.Address!, "Basic")!;
            Assert.Equal(("storage", "p@ss:word"), (credential.UserName, credential.Password));
            Assert.False(proxy.IsBypassed(new Uri("http://10.0.0.5:9000")));
        }

        [Fact]
        public void RejectsNonHttpProxies()
        {
            Assert.Throws<InvalidOperationException>(() => S3StorageService.StorageProxy("https://proxy:3129"));
        }
    }
}
