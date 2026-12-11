# DotNet Service

Provides decompilation capabilities using the ILSpy decompiler engine as well as deserialization analysis with functionality pulled from InspectAssembly.

Integrates directly with Dapr's pub/sub and SeaweedFS (S3-compatible object storage) to cut down on process creates via Python.

Original [ILSpy code](https://github.com/icsharpcode/ILSpy/tree/master/ICSharpCode.ILSpyCmd) was adapted (MIT license).

Original [InspectAssembly code](https://github.com/matterpreter/OffensiveCSharp/tree/master/InspectAssembly) is by [@matterpreter](https://github.com/matterpreter/OffensiveCSharp/tree/master/InspectAssembly) under a BSD 3-Clause license.


## Features

- Listens for decompilation requests via Dapr pub/sub
- Downloads .NET assemblies from SeaweedFS object storage
- Decompiles assemblies using the ILSpy decompiler engine natively
- Compresses output to ZIP files
- Uploads results back to SeaweedFS
- Analyzes the original assembly using InspectAssembly
- Publishes decompilation + analysis results via Dapr pub/sub

## Projects and object encryption

Each `dotnet_input` message carries its file's `project_id` (the project's UUID; a message without a valid one is
dropped), and the result on `dotnet_output` carries the same `project_id`. Objects are stored under
`<project id>/<object id>` and encrypted with the project's own key (S3 SSE-C). The service gets the key from web-api
through its Dapr sidecar (`POST /internal/object-keys` with `{"project_id": ..., "write": ...}`, cached for 60 s); a
project whose key is gone (expunged) or that takes no new data
(being expunged) has its message dropped. Downloads and decompiled sources go under `/tmp/nemesis/<project id>/`,
which is cleared at startup.

## Environment Variables

The following environment variables are required:

- `S3_ENDPOINT` - S3-compatible storage endpoint (e.g., `http://seaweedfs:8333`)
- `S3_ACCESS_KEY` - S3 access key
- `S3_SECRET_KEY` - S3 secret key
- `S3_BUCKET` - S3 bucket name (e.g., `files`)
- `DAPR_HTTP_PORT`, `DAPR_API_TOKEN` - the sidecar the project keys are asked through

## Tests

Unit tests live in `tests/` (xUnit). Without a local .NET SDK, run them in the SDK image:

```bash
cd projects/dotnet_service
docker run --rm -v "$PWD":/src -w /src/tests mcr.microsoft.com/dotnet/sdk:11.0 dotnet test
```

`SseCOverPlainHttpAgainstARealStore` checks SSE-C against a real S3 store when `NEMESIS_TEST_S3_ENDPOINT`,
`NEMESIS_TEST_S3_ACCESS_KEY`, `NEMESIS_TEST_S3_SECRET_KEY` and `NEMESIS_TEST_S3_BUCKET` are set (skipped otherwise).
