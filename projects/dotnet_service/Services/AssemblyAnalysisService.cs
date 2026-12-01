using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using ILSpyDecompilerService.Models;
using Microsoft.Extensions.Logging;
using Mono.Cecil;
using Mono.Cecil.Cil;
using Newtonsoft.Json;

namespace ILSpyDecompilerService.Services
{
    public class AssemblyAnalysisService
    {
        private readonly ILogger<AssemblyAnalysisService> _logger;
        
        private const string BF_DESERIALIZE = "System.Runtime.Serialization.Formatters.Binary.BinaryFormatter::Deserialize";
        private const string BF_UNSAFE_DESERIALIZE = "System.Runtime.Serialization.Formatters.Binary.BinaryFormatter::UnsafeDeserialize";
        private const string IFORMATTER_DESERIALIZE = "System.Runtime.Serialization.IFormatter::Deserialize";
        private const string FORMATTER_DESERIALIZE = "System.Runtime.Serialization.Formatter::Deserialize";
        private const string DC_JSON_READ_OBJ = "System.Runtime.Serialization.Json.DataContractJsonSerializer::ReadObject";
        private const string DC_XML_READ_OBJ = "System.Runtime.Serialization.DataContractSerializer::ReadObject";
        // Roslyn calls the original virtual declaration, so DataContractSerializer, DataContractJsonSerializer and
        // NetDataContractSerializer.ReadObject(Stream) all compile to this
        private const string XML_OBJECT_SERIALIZER_READ_OBJ = "System.Runtime.Serialization.XmlObjectSerializer::ReadObject";
        private const string JS_SERIALIZER_DESERIALIZE = "System.Web.Script.Serialization.JavaScriptSerializer::Deserialize";
        private const string JS_SERIALIZER_DESERIALIZE_OBJECT = "System.Web.Script.Serialization.JavaScriptSerializer::DeserializeObject";
        private const string LOS_FORMATTER_DESERIALIZE = "System.Web.UI.LosFormatter::Deserialize";
        private const string NET_DATA_CONTRACT_READ_OBJ = "System.Runtime.Serialization.NetDataContractSerializer::ReadObject";
        private const string NET_DATA_CONTRACT_DESERIALIZE = "System.Runtime.Serialization.NetDataContractSerializer::Deserialize";
        private const string OBJ_STATE_FORMATTER_DESERIALIZE = "System.Web.UI.ObjectStateFormatter::Deserialize";
        private const string SOAP_FORMATTER_DESERIALIZE = "System.Runtime.Serialization.Formatters.Soap.SoapFormatter::Deserialize";
        private const string XML_SERIALIZER_DESERIALIZE = "System.Xml.Serialization.XmlSerializer::Deserialize";
        private const string REGISTER_CHANNEL = "System.Runtime.Remoting.Channels.ChannelServices::RegisterChannel";
        private const string BINARY_SINK_TYPE_FILTER_LEVEL = "System.Runtime.Remoting.Channels.BinaryServerFormatterSinkProvider::set_TypeFilterLevel";
        private const string SOAP_SINK_TYPE_FILTER_LEVEL = "System.Runtime.Remoting.Channels.SoapServerFormatterSinkProvider::set_TypeFilterLevel";
        private const string WCF_SERVER_STRING = "System.ServiceModel.ServiceHost::AddServiceEndpoint";
        private const string WCF_SERVER_BASE_STRING = "System.ServiceModel.ServiceHostBase::AddServiceEndpoint";
        private const string WCF_CLIENT_STRING = "System.ServiceModel.ChannelFactory::CreateChannel";
        private const string JSCRIPT_EVALUATION = "Microsoft.JScript.Eval::JScriptEvaluate";
        private const string POWERSHELL_EVALUATION = "System.Management.Automation.Runspaces.Pipeline::Invoke";
        private const string POWERSHELL_INVOKE = "System.Management.Automation.PowerShell::Invoke";
        private const string PROCESS_START = "System.Diagnostics.Process::Start";

        // TypeFilterLevel.Full; Low is 2
        private const int TYPE_FILTER_LEVEL_FULL = 3;

        private enum GadgetKind { Deserialization, Execution, WcfServer, WcfClient, Remoting, RemotingFilterLevel }

        // Keyed by "<declaring type>::<method>" of the called method (generic arity stripped from the type name).
        // Both base/interface declarations and concrete types are listed: the compiler emits whichever declaration
        // the call binds to.
        private static readonly Dictionary<string, (string Gadget, GadgetKind Kind)> KnownCalls = new()
        {
            [BF_DESERIALIZE] = (BF_DESERIALIZE, GadgetKind.Deserialization),
            [BF_UNSAFE_DESERIALIZE] = (BF_UNSAFE_DESERIALIZE, GadgetKind.Deserialization),
            [IFORMATTER_DESERIALIZE] = (IFORMATTER_DESERIALIZE, GadgetKind.Deserialization),
            [FORMATTER_DESERIALIZE] = (FORMATTER_DESERIALIZE, GadgetKind.Deserialization),
            [DC_JSON_READ_OBJ] = (DC_JSON_READ_OBJ, GadgetKind.Deserialization),
            [DC_XML_READ_OBJ] = (DC_XML_READ_OBJ, GadgetKind.Deserialization),
            [XML_OBJECT_SERIALIZER_READ_OBJ] = (XML_OBJECT_SERIALIZER_READ_OBJ, GadgetKind.Deserialization),
            [JS_SERIALIZER_DESERIALIZE] = (JS_SERIALIZER_DESERIALIZE, GadgetKind.Deserialization),
            [JS_SERIALIZER_DESERIALIZE_OBJECT] = (JS_SERIALIZER_DESERIALIZE_OBJECT, GadgetKind.Deserialization),
            [LOS_FORMATTER_DESERIALIZE] = (LOS_FORMATTER_DESERIALIZE, GadgetKind.Deserialization),
            [NET_DATA_CONTRACT_READ_OBJ] = (NET_DATA_CONTRACT_READ_OBJ, GadgetKind.Deserialization),
            [NET_DATA_CONTRACT_DESERIALIZE] = (NET_DATA_CONTRACT_DESERIALIZE, GadgetKind.Deserialization),
            [OBJ_STATE_FORMATTER_DESERIALIZE] = (OBJ_STATE_FORMATTER_DESERIALIZE, GadgetKind.Deserialization),
            [SOAP_FORMATTER_DESERIALIZE] = (SOAP_FORMATTER_DESERIALIZE, GadgetKind.Deserialization),
            [XML_SERIALIZER_DESERIALIZE] = (XML_SERIALIZER_DESERIALIZE, GadgetKind.Deserialization),
            [JSCRIPT_EVALUATION] = (JSCRIPT_EVALUATION, GadgetKind.Execution),
            [POWERSHELL_EVALUATION] = (POWERSHELL_EVALUATION, GadgetKind.Execution),
            [POWERSHELL_INVOKE] = (POWERSHELL_INVOKE, GadgetKind.Execution),
            [PROCESS_START] = (PROCESS_START, GadgetKind.Execution),
            [WCF_SERVER_STRING] = (WCF_SERVER_STRING, GadgetKind.WcfServer),
            [WCF_SERVER_BASE_STRING] = (WCF_SERVER_STRING, GadgetKind.WcfServer),
            [WCF_CLIENT_STRING] = (WCF_CLIENT_STRING, GadgetKind.WcfClient),
            ["System.ServiceModel.DuplexChannelFactory::CreateChannel"] = (WCF_CLIENT_STRING, GadgetKind.WcfClient),
            [REGISTER_CHANNEL] = (REGISTER_CHANNEL, GadgetKind.Remoting),
            [BINARY_SINK_TYPE_FILTER_LEVEL] = (BINARY_SINK_TYPE_FILTER_LEVEL, GadgetKind.RemotingFilterLevel),
            [SOAP_SINK_TYPE_FILTER_LEVEL] = (SOAP_SINK_TYPE_FILTER_LEVEL, GadgetKind.RemotingFilterLevel),
        };

        // Formatter FilterLevel setters: the level applies to Deserialize calls in the same method
        private static readonly HashSet<string> FormatterFilterLevelSetters = new()
        {
            "System.Runtime.Serialization.Formatters.Binary.BinaryFormatter::set_FilterLevel",
            "System.Runtime.Serialization.Formatters.Soap.SoapFormatter::set_FilterLevel",
        };

        private static readonly HashSet<string> FilterLevelGadgets = new()
        {
            BF_DESERIALIZE, BF_UNSAFE_DESERIALIZE, IFORMATTER_DESERIALIZE, FORMATTER_DESERIALIZE, SOAP_FORMATTER_DESERIALIZE,
        };

        public AssemblyAnalysisService(ILogger<AssemblyAnalysisService> logger)
        {
            _logger = logger;
        }

        public string AnalyzeAssembly(string assemblyPath)
        {
            try
            {
                _logger.LogInformation($"Starting analysis of assembly: {assemblyPath}");

                // Validate that the file is actually an assembly
                try
                {
                    AssemblyName.GetAssemblyName(assemblyPath);
                }
                catch
                {
                    var errorResult = new AssemblyAnalysis
                    {
                        AssemblyName = Path.GetFileName(assemblyPath),
                        Error = $"file path {assemblyPath} is not an assembly"
                    };
                    return JsonConvert.SerializeObject(errorResult);
                }

                var result = AnalyzeAssemblyInternal(assemblyPath);
                var json = JsonConvert.SerializeObject(result);

                _logger.LogInformation($"Analysis completed for assembly: {assemblyPath}");
                return json;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, $"Failed to analyze assembly: {assemblyPath}");
                var errorResult = new AssemblyAnalysis
                {
                    AssemblyName = Path.GetFileName(assemblyPath),
                    Error = ex.Message
                };
                return JsonConvert.SerializeObject(errorResult);
            }
        }

        /// <summary>"Namespace.Type::Method" for a called method, with the generic arity removed from the type name
        /// (ChannelFactory`1&lt;IFoo&gt; becomes ChannelFactory).</summary>
        private static string CallKey(MethodReference method)
        {
            TypeReference type = method.DeclaringType?.GetElementType();
            if (type == null)
                return null;
            string typeName = type.FullName;
            int tick = typeName.IndexOf('`');
            if (tick >= 0)
                typeName = typeName.Substring(0, tick);
            return $"{typeName}::{method.Name}";
        }

        /// <summary>The value an ldc.i4* instruction pushes, or null for any other instruction.</summary>
        private static int? Int32Constant(Instruction instruction)
        {
            switch (instruction.OpCode.Code)
            {
                case Code.Ldc_I4_M1: return -1;
                case Code.Ldc_I4_0: return 0;
                case Code.Ldc_I4_1: return 1;
                case Code.Ldc_I4_2: return 2;
                case Code.Ldc_I4_3: return 3;
                case Code.Ldc_I4_4: return 4;
                case Code.Ldc_I4_5: return 5;
                case Code.Ldc_I4_6: return 6;
                case Code.Ldc_I4_7: return 7;
                case Code.Ldc_I4_8: return 8;
                case Code.Ldc_I4_S: return (sbyte)instruction.Operand;
                case Code.Ldc_I4: return (int)instruction.Operand;
                default: return null;
            }
        }

        private AssemblyAnalysis AnalyzeAssemblyInternal(string assemblyPath)
        {
            List<GadgetItem> listGadgets = new List<GadgetItem>();

            // Parse the target assembly and get its types
            using AssemblyDefinition assembly = AssemblyDefinition.ReadAssembly(assemblyPath);
            IEnumerable<TypeDefinition> allTypes = assembly.MainModule.GetTypes();

            // Pull out all the types with methods that we want to look at
            var validTypes = allTypes.SelectMany(t => t.Methods.Select(m => new { t, m }))
                .Where(x => x.m.HasBody);

            foreach (var method in validTypes)
            {
                // Per-method state: a FilterLevel set or a channel created in one method says nothing about another
                int? lastConstant = null;
                string filterLevel = "Low";
                string remotingChannel = "";
                string methodAppearance = $"{method.t.Name}.{method.m.Name}";

                // Disassemble the method and check for potentially vulnerable functions
                foreach (var instruction in method.m.Body.Instructions)
                {
                    int? constant = Int32Constant(instruction);
                    if (constant.HasValue)
                    {
                        lastConstant = constant;
                        continue;
                    }

                    Code code = instruction.OpCode.Code;
                    if (code == Code.Newobj && instruction.Operand is MethodReference ctor)
                    {
                        // .NET Remoting channel construction, e.g. System.Runtime.Remoting.Channels.Tcp.TcpChannel
                        string ns = ctor.DeclaringType?.Namespace ?? "";
                        if (ns.StartsWith("System.Runtime.Remoting.Channels.", StringComparison.Ordinal))
                            remotingChannel = ns.Substring("System.Runtime.Remoting.Channels.".Length);
                        continue;
                    }

                    // Static calls use `call`; instance calls use `callvirt`, or `call` on a non-null receiver
                    if ((code != Code.Call && code != Code.Callvirt) || instruction.Operand is not MethodReference called)
                        continue;

                    string key = CallKey(called);
                    if (key == null)
                        continue;

                    if (FormatterFilterLevelSetters.Contains(key))
                    {
                        filterLevel = lastConstant == TYPE_FILTER_LEVEL_FULL ? "Full" : "Low";
                        continue;
                    }

                    if (!KnownCalls.TryGetValue(key, out var known))
                        continue;

                    var gadget = new GadgetItem
                    {
                        GadgetName = known.Gadget,
                        MethodAppearance = methodAppearance,
                    };
                    switch (known.Kind)
                    {
                        case GadgetKind.Deserialization:
                            if (FilterLevelGadgets.Contains(known.Gadget))
                                gadget.FilterLevel = filterLevel;
                            break;
                        case GadgetKind.Execution:
                            gadget.IsExecution = true;
                            break;
                        case GadgetKind.WcfServer:
                            gadget.IsWCFServer = true;
                            break;
                        case GadgetKind.WcfClient:
                            gadget.IsWCFClient = true;
                            break;
                        case GadgetKind.Remoting:
                            gadget.IsDotNetRemoting = true;
                            gadget.RemotingChannel = remotingChannel;
                            break;
                        case GadgetKind.RemotingFilterLevel:
                            // A remoting server formatter sink with TypeFilterLevel.Full accepts any serialized type
                            gadget.IsDotNetRemoting = true;
                            gadget.FilterLevel = lastConstant == TYPE_FILTER_LEVEL_FULL ? "Full" : "Low";
                            break;
                    }
                    listGadgets.Add(gadget);
                }
            }

            // Report the assembly's own name: the file on disk is a downloaded temp file (tmpXXXX.tmp)
            string assemblyName = assembly.Name?.Name;
            if (string.IsNullOrEmpty(assemblyName))
                assemblyName = Path.GetFileName(assemblyPath);

            return CreateAssemblyAnalysis(assemblyName, listGadgets.ToArray());
        }

        private AssemblyAnalysis CreateAssemblyAnalysis(string assemblyName, GadgetItem[] items)
        {
            var analysis = new AssemblyAnalysis
            {
                AssemblyName = assemblyName,
                IsWCFClient = false,
                IsWCFServer = false,
                SerializationGadgetCalls = new Dictionary<string, Models.MethodInfo[]>(),
                ClientCalls = new Dictionary<string, Models.MethodInfo[]>(),
                WcfServerCalls = new Dictionary<string, Models.MethodInfo[]>(),
                RemotingCalls = new Dictionary<string, Models.MethodInfo[]>(),
                ExecutionCalls = new Dictionary<string, Models.MethodInfo[]>()
            };

            Dictionary<string, List<Models.MethodInfo>> temp = new Dictionary<string, List<Models.MethodInfo>>();
            Dictionary<string, List<Models.MethodInfo>> tempClient = new Dictionary<string, List<Models.MethodInfo>>();
            Dictionary<string, List<Models.MethodInfo>> tempServer = new Dictionary<string, List<Models.MethodInfo>>();
            Dictionary<string, List<Models.MethodInfo>> tempRemoting = new Dictionary<string, List<Models.MethodInfo>>();
            Dictionary<string, List<Models.MethodInfo>> tempExecution = new Dictionary<string, List<Models.MethodInfo>>();
            List<string> dnRemotingChannels = new List<string>();

            foreach (var gadget in items)
            {
                // Each gadget goes to exactly one bucket, so a WCF, remoting or execution call never also leaves an
                // empty entry in SerializationGadgetCalls
                Dictionary<string, List<Models.MethodInfo>> bucket;
                if (gadget.IsWCFClient)
                    bucket = tempClient;
                else if (gadget.IsWCFServer)
                    bucket = tempServer;
                else if (gadget.IsDotNetRemoting)
                    bucket = tempRemoting;
                else if (gadget.IsExecution)
                    bucket = tempExecution;
                else
                    bucket = temp;

                if (!bucket.TryGetValue(gadget.GadgetName, out var calls))
                {
                    calls = new List<Models.MethodInfo>();
                    bucket[gadget.GadgetName] = calls;
                }
                calls.Add(new Models.MethodInfo
                {
                    MethodName = gadget.MethodAppearance,
                    FilterLevel = gadget.FilterLevel
                });

                if (gadget.IsDotNetRemoting && !string.IsNullOrEmpty(gadget.RemotingChannel)
                    && !dnRemotingChannels.Contains(gadget.RemotingChannel))
                    dnRemotingChannels.Add(gadget.RemotingChannel);
            }

            analysis.IsWCFClient = items.Any(g => g.IsWCFClient);
            analysis.IsWCFServer = items.Any(g => g.IsWCFServer);
            analysis.RemotingChannels = dnRemotingChannels.ToArray();

            foreach (var key in temp.Keys)
            {
                if (!string.IsNullOrEmpty(key))
                    analysis.SerializationGadgetCalls[key] = temp[key].ToArray();
            }
            foreach (var key in tempClient.Keys)
            {
                if (!string.IsNullOrEmpty(key))
                    analysis.ClientCalls[key] = tempClient[key].ToArray();
            }
            foreach (var key in tempServer.Keys)
            {
                if (!string.IsNullOrEmpty(key))
                    analysis.WcfServerCalls[key] = tempServer[key].ToArray();
            }
            foreach (var key in tempRemoting.Keys)
            {
                if (!string.IsNullOrEmpty(key))
                    analysis.RemotingCalls[key] = tempRemoting[key].ToArray();
            }
            foreach (var key in tempExecution.Keys)
            {
                if (!string.IsNullOrEmpty(key))
                    analysis.ExecutionCalls[key] = tempExecution[key].ToArray();
            }

            return analysis;
        }
    }
}