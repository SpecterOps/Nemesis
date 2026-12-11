using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using ILSpyDecompilerService.Models;

namespace ILSpyDecompilerService.Services
{
    /// <summary>
    /// Turns an assembly analysis (and the decompiled sources) into the result file-enrichment stores: the
    /// "dotnet_vulns" finding with its markdown summary, the decompilation transform, and the decompiled zip as a
    /// derived file to enrich.
    /// </summary>
    public static class FindingBuilder
    {
        public const string FindingName = "dotnet_vulns";
        public const int FindingSeverity = 8;
        public const string DecompiledPathSuffix = "decompiled.zip";

        /// <summary>True when the analysis found something worth a finding (and did not fail).</summary>
        public static bool IsSignificant(AssemblyAnalysis analysis)
        {
            if (!string.IsNullOrEmpty(analysis.Error))
            {
                return false;
            }
            return analysis.IsWCFServer
                || analysis.IsWCFClient
                || (analysis.RemotingChannels?.Length ?? 0) > 0
                || HasEntries(analysis.SerializationGadgetCalls)
                || HasEntries(analysis.WcfServerCalls)
                || HasEntries(analysis.ClientCalls)
                || HasEntries(analysis.RemotingCalls)
                || HasEntries(analysis.ExecutionCalls);
        }

        private static bool HasEntries(Dictionary<string, MethodInfo[]>? calls) => calls is { Count: > 0 };

        // Python's str() of a bool, which the summary has always shown
        private static string PyBool(bool value) => value ? "True" : "False";

        /// <summary>The markdown summary of an analysis' finding.</summary>
        public static string Summary(AssemblyAnalysis analysis, string findingId)
        {
            var sb = new StringBuilder();
            sb.Append($"# .NET Assembly Analysis: {analysis.AssemblyName}\n\n");
            sb.Append("### Metadata\n");
            sb.Append($"* **Finding ID**: {findingId}\n");
            sb.Append($"* **Assembly Name**: {analysis.AssemblyName}\n");
            sb.Append($"* **WCF Server**: {PyBool(analysis.IsWCFServer)}\n");
            sb.Append($"* **WCF Client**: {PyBool(analysis.IsWCFClient)}\n\n");

            if (analysis.RemotingChannels is { Length: > 0 })
            {
                sb.Append("### Remoting Channels\n");
                foreach (var channel in analysis.RemotingChannels)
                {
                    sb.Append($"* {channel}\n");
                }
                sb.Append('\n');
            }

            AppendMethodSection(sb, "Serialization Gadget Calls", analysis.SerializationGadgetCalls);
            AppendMethodSection(sb, "WCF Server Calls", analysis.WcfServerCalls);
            AppendMethodSection(sb, "Client Calls", analysis.ClientCalls);
            AppendMethodSection(sb, "Remoting Calls", analysis.RemotingCalls);
            AppendMethodSection(sb, "Execution Calls", analysis.ExecutionCalls);
            return sb.ToString();
        }

        private static void AppendMethodSection(StringBuilder sb, string title, Dictionary<string, MethodInfo[]>? calls)
        {
            if (!HasEntries(calls))
            {
                return;
            }
            sb.Append($"### {title}\n");
            foreach (var (category, methods) in calls!)
            {
                if (methods is not { Length: > 0 })
                {
                    continue;
                }
                sb.Append($"\n#### {category}\n");
                foreach (var method in methods)
                {
                    // A missing level shows as Python's None, as it always has
                    sb.Append($"* `{method.MethodName}` (Level: {method.FilterLevel ?? "None"})\n");
                }
            }
            sb.Append('\n');
        }

        /// <summary>Builds the published result for one processed assembly.</summary>
        /// <param name="objectId">The analyzed file</param>
        /// <param name="projectId">Its project's id (echoed in the result)</param>
        /// <param name="fileName">Its file name (names the decompiled zip)</param>
        /// <param name="analysis">The analysis, or null when it produced nothing usable</param>
        /// <param name="decompilationObjectId">The uploaded decompiled zip, or null when decompilation failed</param>
        public static DotNetEnrichmentResult Build(
            string objectId, Guid projectId, string fileName, AssemblyAnalysis? analysis, string? decompilationObjectId)
        {
            var result = new DotNetEnrichmentResult
            {
                ObjectId = objectId,
                ProjectId = projectId,
                Results = analysis == null ? null : new DotNetResults { InspectAssembly = analysis },
            };

            if (decompilationObjectId != null)
            {
                result.Transforms.Add(new DecompilationTransform
                {
                    ObjectId = decompilationObjectId,
                    Metadata = new DecompilationTransformMetadata { FileName = $"{fileName}.zip" },
                });
                result.DerivedFiles.Add(new DerivedFile { ObjectId = decompilationObjectId, PathSuffix = DecompiledPathSuffix });
            }

            if (analysis != null && IsSignificant(analysis))
            {
                result.Findings.Add(new DotNetFinding
                {
                    Category = FindingCategory.Vulnerability,
                    FindingName = FindingName,
                    OriginType = FindingOrigin.EnrichmentModule,
                    OriginName = DotNetEnrichmentResult.DotNetModuleName,
                    ObjectId = objectId,
                    Severity = FindingSeverity,
                    RawData = analysis,
                    Data = new List<FindingSummary>
                    {
                        new() { Metadata = new FindingSummaryMetadata { Summary = Summary(analysis, Guid.NewGuid().ToString()) } },
                    },
                });
            }
            return result;
        }
    }
}
