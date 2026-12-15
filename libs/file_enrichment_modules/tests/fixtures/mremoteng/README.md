# mRemoteNG configuration fixtures

These files are the raw output of the configuration writers in official mRemoteNG release binaries invoked under Wine. The connection values and passwords are synthetic. All hosts use the reserved `.invalid` domain.

| Release | Assembly version | Configuration version |
| --- | --- | --- |
| [1.74](https://github.com/mRemoteNG/mRemoteNG/releases/tag/v1.74) | `1.74.6023.15358` | 2.5 |
| [1.75](https://github.com/mRemoteNG/mRemoteNG/releases/tag/v1.75) | `1.75.6269.29939` | 2.6 |
| [1.76.20](https://github.com/mRemoteNG/mRemoteNG/releases/tag/v1.76.20) | `1.76.20.24669` | 2.6 |
| [1.77.1](https://github.com/mRemoteNG/mRemoteNG/releases/tag/v1.77.1) | `1.77.1.27713` | 2.7 |
| [1.78.2 nightly](https://github.com/mRemoteNG/mRemoteNG/releases/tag/20261111-v1.78.2-NB-%283782%29) | `1.78.2.3782` | 2.9 |

- `default.xml` uses AES-GCM and the default master password with individually encrypted fields.
- `full.xml` uses AES-GCM and the default master password with full-file encryption and 5,000 KDF iterations.
- `custom-full.xml` uses AES-GCM and the synthetic master password `fixture-custom`.
- `eax-full.xml` uses AES-EAX with full-file encryption.
- `legacy.xml` contains a v2.5 XML config. `legacy-full.bin` is the 1.74 writer's opaque full-file ciphertext.

Preserve each file's original bytes, including any byte-order mark or Windows line endings.
