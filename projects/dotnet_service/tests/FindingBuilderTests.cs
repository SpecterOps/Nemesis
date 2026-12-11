using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using Dapr.Client;
using ILSpyDecompilerService.Models;
using ILSpyDecompilerService.Services;
using Xunit;

namespace ILSpyDecompilerService.Tests
{
    public class FindingBuilderTests
    {
        private const string ObjectId = "5b0f6d1e-8c2a-4f3e-9d7b-1a2b3c4d5e6f";
        private static readonly Guid ProjectId = Guid.Parse("0b9c1c7e-6a59-4c4b-9d4e-3a3f1d2b7c11");

        /// <summary>The options PublishEventAsync serializes with (what file-enrichment actually receives).</summary>
        private static JsonSerializerOptions DaprJson() => new DaprClientBuilder().Build().JsonSerializerOptions;

        private static AssemblyAnalysis Gadgets() => new()
        {
            AssemblyName = "GadgetLib",
            SerializationGadgetCalls = new Dictionary<string, MethodInfo[]>
            {
                ["BinaryFormatter"] = new[] { new MethodInfo { MethodName = "GadgetLib.Loader::Load", FilterLevel = "Full" } },
                ["Empty"] = Array.Empty<MethodInfo>(),
            },
            ExecutionCalls = new Dictionary<string, MethodInfo[]>
            {
                ["Process.Start"] = new[] { new MethodInfo { MethodName = "GadgetLib.Loader::Run" } },
            },
        };

        [Fact]
        public void Summary_MatchesThePythonFormat()
        {
            var analysis = Gadgets();
            analysis.RemotingChannels = new[] { "tcp" };
            var expected =
                "# .NET Assembly Analysis: GadgetLib\n\n### Metadata\n* **Finding ID**: FID\n* **Assembly Name**: GadgetLib\n" +
                "* **WCF Server**: False\n* **WCF Client**: False\n\n### Remoting Channels\n* tcp\n\n" +
                "### Serialization Gadget Calls\n\n#### BinaryFormatter\n* `GadgetLib.Loader::Load` (Level: Full)\n\n" +
                "### Execution Calls\n\n#### Process.Start\n* `GadgetLib.Loader::Run` (Level: None)\n\n";
            Assert.Equal(expected, FindingBuilder.Summary(analysis, "FID"));
        }

        [Fact]
        public void Summary_OmitsEmptySections()
        {
            var summary = FindingBuilder.Summary(new AssemblyAnalysis { AssemblyName = "Plain", IsWCFServer = true }, "FID");
            Assert.Equal(
                "# .NET Assembly Analysis: Plain\n\n### Metadata\n* **Finding ID**: FID\n* **Assembly Name**: Plain\n" +
                "* **WCF Server**: True\n* **WCF Client**: False\n\n",
                summary);
        }

        [Theory]
        [InlineData(true, false, false, true)]
        [InlineData(false, true, false, true)]
        [InlineData(false, false, true, true)]
        [InlineData(false, false, false, false)]
        public void IsSignificant_ByFlagsAndCalls(bool wcfServer, bool wcfClient, bool channel, bool expected)
        {
            var analysis = new AssemblyAnalysis
            {
                AssemblyName = "A",
                IsWCFServer = wcfServer,
                IsWCFClient = wcfClient,
                RemotingChannels = channel ? new[] { "http" } : Array.Empty<string>(),
                ExecutionCalls = new Dictionary<string, MethodInfo[]>(),
            };
            Assert.Equal(expected, FindingBuilder.IsSignificant(analysis));
        }

        [Fact]
        public void Build_SignificantAnalysisWithDecompilation()
        {
            var result = FindingBuilder.Build(ObjectId, ProjectId, "GadgetLib.dll", Gadgets(), "dec-1");

            Assert.Equal("dotnet_service", result.ModuleName);
            Assert.Equal(ProjectId, result.ProjectId);
            Assert.Same(result.Results!.InspectAssembly.SerializationGadgetCalls, result.Findings[0].RawData.SerializationGadgetCalls);
            var finding = Assert.Single(result.Findings);
            Assert.Equal(("dotnet_vulns", "vulnerability", 8, "enrichment_module", "dotnet_service", ObjectId),
                (finding.FindingName, finding.Category, finding.Severity, finding.OriginType, finding.OriginName, finding.ObjectId));
            Assert.Equal("finding_summary", Assert.Single(finding.Data).Type);
            Assert.Matches(@"\* \*\*Finding ID\*\*: [0-9a-f-]{36}\n", finding.Data[0].Metadata.Summary);

            var transform = Assert.Single(result.Transforms);
            Assert.Equal(("decompilation", "dec-1", "GadgetLib.dll.zip", true, "Decompiled Source Code"),
                (transform.Type, transform.ObjectId, transform.Metadata.FileName, transform.Metadata.OfferAsDownload, transform.Metadata.DisplayTitle));
            var derived = Assert.Single(result.DerivedFiles);
            Assert.Equal(("dec-1", "decompiled.zip"), (derived.ObjectId, derived.PathSuffix));
        }

        [Fact]
        public void Build_AnalysisErrorMakesNoFinding()
        {
            var analysis = Gadgets();
            analysis.Error = "file path x is not an assembly";
            var result = FindingBuilder.Build(ObjectId, ProjectId, "x.dll", analysis, null);
            Assert.Empty(result.Findings);
            Assert.Empty(result.Transforms);
            Assert.Empty(result.DerivedFiles);
            Assert.NotNull(result.Results);
        }

        [Fact]
        public void Build_NothingSignificantAndNoAnalysis()
        {
            Assert.Empty(FindingBuilder.Build(ObjectId, ProjectId, "a.dll", new AssemblyAnalysis { AssemblyName = "A" }, "d").Findings);
            var noAnalysis = FindingBuilder.Build(ObjectId, ProjectId, "a.dll", null, null);
            Assert.Null(noAnalysis.Results);
            Assert.Empty(noAnalysis.Findings);
        }

        [Fact]
        public void Serialized_UsesThePythonFieldNames()
        {
            // DaprClient's System.Text.Json options rename properties to camelCase unless they are named explicitly
            var json = JsonSerializer.Serialize(FindingBuilder.Build(ObjectId, ProjectId, "GadgetLib.dll", Gadgets(), "dec-1"), DaprJson());
            Assert.Contains("\"project_id\":\"0b9c1c7e-6a59-4c4b-9d4e-3a3f1d2b7c11\"", json);
            foreach (var key in new[] { "\"object_id\"", "\"module_name\"", "\"inspect_assembly\"", "\"AssemblyName\"", "\"SerializationGadgetCalls\"",
                                        "\"MethodName\"", "\"FilterLevel\"", "\"finding_name\"", "\"raw_data\"", "\"derived_files\"", "\"path_suffix\"", "\"offer_as_download\"" })
            {
                Assert.Contains(key, json);
            }
            Assert.DoesNotContain("\"assemblyName\"", json);
        }

        /// <summary>
        /// Writes a result to the file-enrichment test fixtures, which a Python test validates against
        /// common.models.DotNetEnrichmentResult (catches field/enum drift between the services).
        /// </summary>
        [Fact]
        public void WriteContractFixture()
        {
            var dir = Environment.GetEnvironmentVariable("CONTRACT_FIXTURE_DIR")
                ?? Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", "..", "file_enrichment", "tests", "fixtures", "external_results"));
            var result = FindingBuilder.Build("8c4ad9b5-3c1a-4c55-9f5e-1f8f2a6e0c11", Guid.Parse("3f2a9c4e-1b7d-4e8a-9c6f-2d5b8a1e7c30"), "GadgetLib.dll", Gadgets(), "4f7a2b9c-0d1e-5f60-8a7b-9c0d1e2f3a4b");
            result.Findings[0].Data[0] = new FindingSummary
            {
                Metadata = new FindingSummaryMetadata { Summary = FindingBuilder.Summary(Gadgets(), "00000000-0000-4000-8000-000000000000") },
            };
            Directory.CreateDirectory(dir);
            var options = new JsonSerializerOptions(DaprJson()) { WriteIndented = true };
            File.WriteAllText(Path.Combine(dir, "dotnet_result.json"), JsonSerializer.Serialize(result, options) + "\n");
        }

        /// <summary>
        /// For the cross-language differential check: for each analysis in $DIFF_DOTNET_CASES (Newtonsoft JSON, as the
        /// analysis service produced it), writes the old payload (the analysis as the Newtonsoft string the previous
        /// output message carried) and the new one (the result as DaprClient serializes it) to $DIFF_DOTNET_OUT.
        /// </summary>
        [Fact]
        public void WriteDifferentialPayloads()
        {
            var casesPath = Environment.GetEnvironmentVariable("DIFF_DOTNET_CASES");
            var outPath = Environment.GetEnvironmentVariable("DIFF_DOTNET_OUT");
            if (casesPath == null || outPath == null)
            {
                return;
            }
            var cases = Newtonsoft.Json.Linq.JArray.Parse(File.ReadAllText(casesPath));
            var outputs = new List<Dictionary<string, string?>>();
            foreach (var item in cases)
            {
                var analysis = item.Type == Newtonsoft.Json.Linq.JTokenType.Null ? null : item.ToObject<AssemblyAnalysis>();
                outputs.Add(new Dictionary<string, string?>
                {
                    ["old_analysis"] = analysis == null ? null : Newtonsoft.Json.JsonConvert.SerializeObject(analysis),
                    ["new_result"] = JsonSerializer.Serialize(FindingBuilder.Build(ObjectId, ProjectId, "Gadget Lib é.dll", analysis, "dec-1"), DaprJson()),
                });
            }
            File.WriteAllText(outPath, JsonSerializer.Serialize(outputs));
        }
    }
}
