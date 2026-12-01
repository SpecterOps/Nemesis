using Newtonsoft.Json;
using System.Collections.Generic;
using System.Text.Json.Serialization;

namespace ILSpyDecompilerService.Models
{
    public class InputMessage
    {
        [JsonProperty("object_id")]
        public string? ObjectId { get; set; }

        /// <summary>The assembly's file name (names the decompiled sources' zip)</summary>
        [JsonProperty("file_name")]
        public string? FileName { get; set; }
    }

    public class OutputMessage
    {
        [JsonProperty("object_id")]
        public required string ObjectId { get; set; }
        
        [JsonProperty("decompilation")]
        public string? Decompilation { get; set; }
        
        [JsonProperty("analysis")]
        public string? Analysis { get; set; }
    }

    public class AssemblyAnalysis
    {
        [JsonPropertyName("AssemblyName")]
        public required string AssemblyName { get; set; }
        [JsonPropertyName("Error")]
        public string? Error { get; set; }
        [JsonPropertyName("RemotingChannels")]
        public string[]? RemotingChannels { get; set; }
        [JsonPropertyName("IsWCFServer")]
        public bool IsWCFServer { get; set; }
        [JsonPropertyName("IsWCFClient")]
        public bool IsWCFClient { get; set; }
        [JsonPropertyName("SerializationGadgetCalls")]
        public Dictionary<string, MethodInfo[]>? SerializationGadgetCalls { get; set; }
        [JsonPropertyName("WcfServerCalls")]
        public Dictionary<string, MethodInfo[]>? WcfServerCalls { get; set; }
        [JsonPropertyName("ClientCalls")]
        public Dictionary<string, MethodInfo[]>? ClientCalls { get; set; }
        [JsonPropertyName("RemotingCalls")]
        public Dictionary<string, MethodInfo[]>? RemotingCalls { get; set; }
        [JsonPropertyName("ExecutionCalls")]
        public Dictionary<string, MethodInfo[]>? ExecutionCalls { get; set; }
    }

    public class MethodInfo
    {
        [JsonPropertyName("MethodName")]
        public required string MethodName { get; set; }
        [JsonPropertyName("FilterLevel")]
        public string? FilterLevel { get; set; }
    }

    public class GadgetItem
    {
        public bool IsDotNetRemoting { get; set; }
        public string? RemotingChannel { get; set; }
        public bool IsWCFServer { get; set; }
        public bool IsWCFClient { get; set; }
        public bool IsExecution { get; set; }
        public required string GadgetName { get; set; }
        public string? FilterLevel { get; set; }
        public required string MethodAppearance { get; set; }
    }
}