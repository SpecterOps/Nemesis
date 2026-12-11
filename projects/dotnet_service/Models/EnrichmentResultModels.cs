using System;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace ILSpyDecompilerService.Models
{
    // The result published on dotnet_output. It mirrors common.models.DotNetEnrichmentResult in the Python services
    // (file-enrichment stores it as is): property names and string values must match that model. Serialized with
    // System.Text.Json (DaprClient), hence the explicit names.

    /// <summary>common.models.FindingCategory values this service uses.</summary>
    public static class FindingCategory
    {
        public const string Vulnerability = "vulnerability";
    }

    /// <summary>common.models.FindingOrigin values this service uses.</summary>
    public static class FindingOrigin
    {
        public const string EnrichmentModule = "enrichment_module";
    }

    public sealed class FindingSummaryMetadata
    {
        [JsonPropertyName("summary")]
        public required string Summary { get; init; }
    }

    /// <summary>A finding's display object (common.models.FileObject of type "finding_summary").</summary>
    public sealed class FindingSummary
    {
        public const string SummaryType = "finding_summary";

        [JsonPropertyName("type")]
        public string Type { get; init; } = SummaryType;

        [JsonPropertyName("metadata")]
        public required FindingSummaryMetadata Metadata { get; init; }
    }

    /// <summary>A finding made from an assembly analysis (common.models.Finding).</summary>
    public sealed class DotNetFinding
    {
        [JsonPropertyName("category")]
        public required string Category { get; init; }

        [JsonPropertyName("finding_name")]
        public required string FindingName { get; init; }

        [JsonPropertyName("origin_type")]
        public required string OriginType { get; init; }

        [JsonPropertyName("origin_name")]
        public required string OriginName { get; init; }

        [JsonPropertyName("object_id")]
        public required string ObjectId { get; init; }

        [JsonPropertyName("severity")]
        public required int Severity { get; init; }

        [JsonPropertyName("raw_data")]
        public required AssemblyAnalysis RawData { get; init; }

        [JsonPropertyName("data")]
        public required List<FindingSummary> Data { get; init; }
    }

    public sealed class DecompilationTransformMetadata
    {
        [JsonPropertyName("file_name")]
        public required string FileName { get; init; }

        [JsonPropertyName("offer_as_download")]
        public bool OfferAsDownload { get; init; } = true;

        [JsonPropertyName("display_title")]
        public string DisplayTitle { get; init; } = "Decompiled Source Code";
    }

    /// <summary>The decompiled sources (common.models.Transform).</summary>
    public sealed class DecompilationTransform
    {
        public const string TransformType = "decompilation";

        [JsonPropertyName("type")]
        public string Type { get; init; } = TransformType;

        [JsonPropertyName("object_id")]
        public required string ObjectId { get; init; }

        [JsonPropertyName("metadata")]
        public required DecompilationTransformMetadata Metadata { get; init; }
    }

    /// <summary>An output file to submit to Nemesis as a child of the analyzed file (common.models.DerivedFile).</summary>
    public sealed class DerivedFile
    {
        [JsonPropertyName("object_id")]
        public required string ObjectId { get; init; }

        [JsonPropertyName("path_suffix")]
        public required string PathSuffix { get; init; }
    }

    public sealed class DotNetResults
    {
        [JsonPropertyName("inspect_assembly")]
        public required AssemblyAnalysis InspectAssembly { get; init; }
    }

    /// <summary>What the service publishes for each processed assembly.</summary>
    public sealed class DotNetEnrichmentResult
    {
        public const string DotNetModuleName = "dotnet_service";

        [JsonPropertyName("object_id")]
        public required string ObjectId { get; init; }

        /// <summary>The input's project id: every pub/sub message carries its project's id</summary>
        [JsonPropertyName("project_id")]
        public required Guid ProjectId { get; init; }

        [JsonPropertyName("module_name")]
        public string ModuleName { get; init; } = DotNetModuleName;

        [JsonPropertyName("results")]
        public DotNetResults? Results { get; init; }  // null when the analysis produced nothing usable

        [JsonPropertyName("findings")]
        public List<DotNetFinding> Findings { get; init; } = new();

        [JsonPropertyName("transforms")]
        public List<DecompilationTransform> Transforms { get; init; } = new();

        [JsonPropertyName("derived_files")]
        public List<DerivedFile> DerivedFiles { get; init; } = new();
    }
}
