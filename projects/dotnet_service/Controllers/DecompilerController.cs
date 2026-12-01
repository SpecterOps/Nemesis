using Dapr;
using Dapr.Client;
using ILSpyDecompilerService.Models;
using ILSpyDecompilerService.Services;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging;
using Newtonsoft.Json;
using System;
using System.IO;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace ILSpyDecompilerService.Controllers
{
    [ApiController]
    [Route("[controller]")]
    public class DecompilerController : ControllerBase
    {
        private readonly ILogger<DecompilerController> _logger;
        private readonly DaprClient _daprClient;
        private readonly S3StorageService _storageService;
        private readonly DecompilerEngine _decompilerEngine;
        private readonly AssemblyAnalysisService _assemblyAnalysisService;
        private readonly SemaphoreSlim _processingSemaphore;
        private const string PubSubName = "dotnet";
        private const string InputTopicName = "dotnet_input";
        private const string OutputTopicName = "dotnet_output";

        public DecompilerController(
            ILogger<DecompilerController> logger,
            DaprClient daprClient,
            S3StorageService storageService,
            DecompilerEngine decompilerEngine,
            AssemblyAnalysisService assemblyAnalysisService,
            IConfiguration configuration)
        {
            _logger = logger;
            _daprClient = daprClient;
            _storageService = storageService;
            _decompilerEngine = decompilerEngine;
            _assemblyAnalysisService = assemblyAnalysisService;
            
            // Get max concurrent processing from environment variable, default to 5
            var maxConcurrentProcessing = configuration.GetValue<int>("MAX_CONCURRENT_PROCESSING", 5);
            _processingSemaphore = new SemaphoreSlim(maxConcurrentProcessing, maxConcurrentProcessing);
            _logger.LogInformation("Maximum concurrent processing set to: {MaxConcurrentProcessing}", maxConcurrentProcessing);
        }

        [Topic(PubSubName, InputTopicName)]
        [HttpPost("process")]
        public async Task<IActionResult> ProcessDecompilationRequest([FromBody] InputMessage inputMessage)
        {
            var rawObjectJson = JsonConvert.SerializeObject(inputMessage, Formatting.Indented);
            // _logger.LogDebug("Raw input object: {RawObject}", rawObjectJson);

            // Wait for semaphore to limit concurrent processing
            await _processingSemaphore.WaitAsync();
            
            string? downloadedFilePath = null;
            string? outputDirectory = null;
            string? zipFilePath = null;

            try
            {
                _logger.LogInformation("Processing decompilation request for object ID: {ObjectId}", inputMessage?.ObjectId);

                if (string.IsNullOrEmpty(inputMessage?.ObjectId))
                {
                    // Can never succeed: drop it rather than have Dapr retry a 400
                    _logger.LogError("Invalid input message - ObjectId is null or empty; dropping it");
                    return Ok(DeliveryPolicy.Drop);
                }

                var objectId = inputMessage.ObjectId;

                // Download file from Minio
                downloadedFilePath = await _storageService.DownloadFileAsync(objectId);
                _logger.LogDebug("File downloaded to: {downloadedFilePath}", downloadedFilePath);

                // Perform assembly analysis
                _logger.LogInformation("Starting assembly analysis for object ID: {ObjectId}", objectId);
                var analysisResult = _assemblyAnalysisService.AnalyzeAssembly(downloadedFilePath);
                _logger.LogDebug("Assembly analysis completed for: {ObjectId}", objectId);

                // Attempt decompilation - this can fail for obfuscated assemblies with
                // illegal path characters in type/namespace names, so we handle it gracefully
                string? decompilationObjectId = null;
                try
                {
                    outputDirectory = Path.Combine(Path.GetTempPath(), $"{objectId}_source");
                    await _decompilerEngine.DecompileAssemblyAsync(downloadedFilePath, outputDirectory);
                    _logger.LogDebug("File decompiled to: {outputDirectory}", outputDirectory);

                    // Create ZIP file
                    // Stable per input object, so a retried request overwrites its own zip instead of orphaning one
                    decompilationObjectId = DeliveryPolicy.DecompilationObjectId(objectId);
                    zipFilePath = Path.Combine(Path.GetTempPath(), decompilationObjectId);
                    await _decompilerEngine.CreateZipFromDirectoryAsync(outputDirectory, zipFilePath);

                    // Upload ZIP to Minio
                    await _storageService.UploadFileAsync(zipFilePath, decompilationObjectId);
                    _logger.LogDebug("Zip uploaded to: {decompilationObjectId}", decompilationObjectId);
                }
                catch (Exception decompEx)
                {
                    _logger.LogWarning(decompEx, "Decompilation failed for object ID: {ObjectId}, continuing with analysis results only", objectId);
                    decompilationObjectId = null;
                }

                // Publish the result file-enrichment stores as is: the analysis, its finding (if it found anything),
                // and the decompiled sources (if decompilation succeeded) as a transform and a file to enrich
                var fileName = string.IsNullOrEmpty(inputMessage.FileName) ? objectId : inputMessage.FileName;
                var result = FindingBuilder.Build(objectId, fileName, analysisResult, decompilationObjectId);

                await _daprClient.PublishEventAsync(PubSubName, OutputTopicName, result);

                _logger.LogInformation("Successfully processed request for object ID: {ObjectId}, decompilation: {DecompilationSuccess}", objectId, decompilationObjectId != null);

                return Ok(new { success = true, outputId = decompilationObjectId, findings = result.Findings.Count });
            }
            catch (Exception ex) when (DeliveryPolicy.IsPermanent(ex))
            {
                _logger.LogWarning(ex, "Object {ObjectId} no longer exists; dropping the request", inputMessage?.ObjectId);
                return Ok(DeliveryPolicy.Drop);
            }
            catch (Exception ex)
            {
                // Transient (storage or Dapr unavailable): Dapr retries it, a bounded number of times
                _logger.LogError(ex, "Failed to process decompilation request for object ID: {ObjectId}", inputMessage?.ObjectId);
                return StatusCode(500, new { success = false, error = ex.Message });
            }
            finally
            {
                // Cleanup temporary files
                _decompilerEngine.CleanupTemporaryFiles(downloadedFilePath, outputDirectory, zipFilePath);
                
                // Release semaphore
                _processingSemaphore.Release();
            }
        }
    }
}