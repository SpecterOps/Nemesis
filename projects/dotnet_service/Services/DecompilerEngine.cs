using ICSharpCode.Decompiler;
using ICSharpCode.Decompiler.CSharp;
using ICSharpCode.Decompiler.CSharp.ProjectDecompiler;
using ICSharpCode.Decompiler.Metadata;
using Microsoft.Extensions.Logging;
using System;
using System.IO;
using System.IO.Compression;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Threading.Tasks;

namespace ILSpyDecompilerService
{
    public class DecompilerEngine
    {
        private readonly ILogger<DecompilerEngine> _logger;

        public DecompilerEngine(ILogger<DecompilerEngine> logger)
        {
            _logger = logger;
        }

        public async Task<string> DecompileAssemblyAsync(string assemblyPath, string outputDirectory)
        {
            try
            {
                _logger.LogDebug("Starting decompilation");

                var module = new PEFile(assemblyPath);
                var resolver = new UniversalAssemblyResolver(assemblyPath, false, module.Metadata.DetectTargetFrameworkId());

                var decompilerSettings = new DecompilerSettings(LanguageVersion.Latest)
                {
                    ThrowOnAssemblyResolveErrors = false,
                    RemoveDeadCode = false,
                    RemoveDeadStores = false,
                    UseSdkStyleProjectFormat = WholeProjectDecompiler.CanUseSdkStyleProjectFormat(module),
                    UseNestedDirectoriesForNamespaces = false,
                };

                var decompiler = new WholeProjectDecompiler(decompilerSettings, resolver, projectWriter: null, assemblyReferenceClassifier: resolver, debugInfoProvider: null);

                Directory.CreateDirectory(outputDirectory);

                string projectFileName = Path.Combine(outputDirectory, Path.GetFileNameWithoutExtension(assemblyPath) + ".csproj");

                await Task.Run(() =>
                {
                    using (var projectFileWriter = new StreamWriter(File.OpenWrite(projectFileName)))
                    {
                        decompiler.DecompileProject(module, outputDirectory, projectFileWriter);
                    }
                });

                _logger.LogDebug("Decompilation completed");
                return outputDirectory;
            }
            catch (Exception ex)
            {
                _logger.LogError("Failed to decompile the assembly: {ErrorType}", ex.GetType().Name);
                throw;
            }
        }

        public async Task<string> CreateZipFromDirectoryAsync(string sourceDirectory, string zipFilePath)
        {
            try
            {
                _logger.LogDebug("Creating the ZIP file of the decompiled sources");

                await Task.Run(() =>
                {
                    if (File.Exists(zipFilePath))
                        File.Delete(zipFilePath);

                    ZipFile.CreateFromDirectory(sourceDirectory, zipFilePath);
                });

                _logger.LogDebug("ZIP file created");
                return zipFilePath;
            }
            catch (Exception ex)
            {
                _logger.LogError("Failed to create the ZIP file: {ErrorType}", ex.GetType().Name);
                throw;
            }
        }

        /// <summary>Deletes the given temporary files or directories; null entries (never created) are skipped.</summary>
        public void CleanupTemporaryFiles(params string?[] paths)
        {
            foreach (var path in paths)
            {
                if (string.IsNullOrEmpty(path))
                {
                    continue;
                }
                try
                {
                    if (File.Exists(path))
                    {
                        File.Delete(path);
                        _logger.LogDebug("Deleted a temporary file");
                    }
                    else if (Directory.Exists(path))
                    {
                        Directory.Delete(path, true);
                        _logger.LogDebug("Deleted a temporary directory");
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning("Failed to clean up a temporary path: {ErrorType}", ex.GetType().Name);
                }
            }
        }
    }
}
