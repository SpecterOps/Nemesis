using System;
using System.Security.Cryptography;
using System.Text;
using Minio.Exceptions;

namespace ILSpyDecompilerService.Services
{
    /// <summary>
    /// How a failed request is answered to Dapr pub/sub, and the stable ID that makes a retried request idempotent.
    ///
    /// Dapr drops a message answered 200 {"status":"DROP"}; any other non-2xx (except 404) is retried, up to the
    /// bounds in infra/dapr/components/resiliency.yaml, then dead-lettered. So only failures that a retry could fix
    /// (storage or Dapr unavailable) should be answered with an error.
    /// </summary>
    public static class DeliveryPolicy
    {
        /// <summary>Response body that tells Dapr to drop the message.</summary>
        public static readonly object Drop = new { status = "DROP" };

        // Fixed namespace for the decompilation object IDs (UUIDv5, RFC 9562)
        private static readonly Guid DecompilationNamespace = new("6f1c9f5e-3c0a-4d7e-9a51-2b7d0c1e8f42");

        /// <summary>
        /// True when retrying the same message can't succeed: the object to process doesn't exist, or its project is
        /// closed or expunged (no key to read with, no new data taken).
        /// </summary>
        public static bool IsPermanent(Exception ex)
        {
            for (var e = ex; e != null; e = e.InnerException)
            {
                if (e is ObjectNotFoundException || e is BucketNotFoundException || e is NoObjectKeyException
                    || e is ProjectClosedException)
                {
                    return true;
                }
            }
            return false;
        }

        /// <summary>
        /// Object ID for the decompiled sources of <paramref name="objectId"/>: the same on every try, so a retry after a
        /// failed publish overwrites its own upload instead of leaving an orphaned zip behind.
        /// </summary>
        public static string DecompilationObjectId(string objectId)
        {
            Span<byte> ns = stackalloc byte[16];
            DecompilationNamespace.TryWriteBytes(ns, bigEndian: true, out _);
            var name = Encoding.UTF8.GetBytes(objectId);
            var input = new byte[16 + name.Length];
            ns.CopyTo(input);
            name.CopyTo(input, 16);

            var hash = SHA1.HashData(input);
            hash[6] = (byte)((hash[6] & 0x0F) | 0x50); // version 5
            hash[8] = (byte)((hash[8] & 0x3F) | 0x80); // RFC 4122 variant
            return new Guid(hash.AsSpan(0, 16), bigEndian: true).ToString();
        }
    }
}
