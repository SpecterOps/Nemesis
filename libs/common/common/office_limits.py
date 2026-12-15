"""Limits shared by Office enrichment and document conversion."""

# Real EncryptionInfo streams are a few KB. Both msoffcrypto and office2john read them whole.
MAX_ENCRYPTION_INFO_BYTES = 1024 * 1024
