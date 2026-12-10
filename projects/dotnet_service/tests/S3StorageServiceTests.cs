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

        [Fact]
        public void ProjectScratchDirectoryGoesWithItsLastUser()
        {
            var root = S3StorageService.ScratchRoot;
            S3StorageService.ScratchRoot = System.IO.Path.Combine(System.IO.Path.GetTempPath(), $"nemesis-test-{Guid.NewGuid()}");
            try
            {
                var key = new Services.ObjectKey(Guid.NewGuid().ToString(), new byte[32], true);
                var dir = S3StorageService.AcquireProjectScratch(key);
                Assert.Equal(dir, S3StorageService.AcquireProjectScratch(key));
                Assert.True(System.IO.Directory.Exists(dir));

                // Another request still uses it: kept
                S3StorageService.ReleaseProjectScratch(key);
                Assert.True(System.IO.Directory.Exists(dir));

                // The last one, but a file is still there: kept (never deletes data it does not own)
                var file = System.IO.Path.Combine(dir, "left");
                System.IO.File.WriteAllText(file, "x");
                S3StorageService.ReleaseProjectScratch(key);
                Assert.True(System.IO.File.Exists(file));

                // Empty and unused: removed, the root stays
                System.IO.File.Delete(file);
                S3StorageService.AcquireProjectScratch(key);
                S3StorageService.ReleaseProjectScratch(key);
                Assert.False(System.IO.Directory.Exists(dir));
                Assert.True(System.IO.Directory.Exists(S3StorageService.ScratchRoot));
            }
            finally
            {
                S3StorageService.RemoveScratch();
                S3StorageService.ScratchRoot = root;
            }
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
