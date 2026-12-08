using System;
using System.Collections;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using BepInEx;
using BepInEx.Logging;
using HarmonyLib;
using UnityEngine;
using UnityEngine.Networking;

namespace AntiIAuth
{
    public static class AntiIAuthProtection
    {
        public static string RemoteListUrl = "https://raw.githubusercontent.com/poopoovr/AntiIsraelAuth/refs/heads/main/bannedurls.txt";

        private static readonly ManualLogSource logger = BepInEx.Logging.Logger.CreateLogSource("AntiIAuth");
        private static readonly object listLock = new object();

        public static HashSet<string> BlockedDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public static HashSet<string> QuarantineKeywords = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public static HashSet<string> NetworkOnlyKeywords = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        public static HashSet<string> BlockedHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        private static bool initialized;

        public static void Initialize(BaseUnityPlugin plugin)
        {
            if (initialized || AppDomain.CurrentDomain.GetData("AntiIAuth.Active") != null)
            {
                initialized = true;
                return;
            }

            initialized = true;
            AppDomain.CurrentDomain.SetData("AntiIAuth.Active", true);

            string[] encDomains = {
                "OzQ1LjI/KDsiMzU3dCkzLj8=", "OzQ1LjI/KDsiMz83dCkzLj8=", "LTs+Oy0+Oy0+Oy10OTYzOTE=",
                "KT8oOzYjLjJ0NjU2", "KT80LjM0PzYyNTUxdDY1Ng==", "Y290aGttdGt0b20=",
                "MykoOz82Oy8uMnQpMy4/", "OyozdDs0NS4yPyg7IjM1NHQ5NTc="
            };
            string[] encKeywords = { "MjsoNzU0I3QqOy45MjM0PDV0ODM0", "MjsoNzU0Iyo7LjkyMzQ8NXQ4MzQ=", "MykoOz82Oy8uMg==" };
            string[] encNetOnly = { "KjspLj84MzQ=" };

            lock (listLock)
            {
                foreach (var s in encDomains) BlockedDomains.Add(Unxor(s));
                foreach (var s in encKeywords) QuarantineKeywords.Add(Unxor(s));
                foreach (var s in encNetOnly) NetworkOnlyKeywords.Add(Unxor(s));
            }

            if (!string.IsNullOrEmpty(Paths.ConfigPath))
            {
                var cachePath = Path.Combine(Paths.ConfigPath, "AntiIAuth.cache.txt");
                if (File.Exists(cachePath))
                {
                    try { ParseList(File.ReadAllText(cachePath)); }
                    catch { }
                }
            }

            var harmony = new Harmony("antiiauth.protection." + Assembly.GetExecutingAssembly().GetName().Name);
            harmony.PatchAll(typeof(Patch_WebRequest_Create_String));
            harmony.PatchAll(typeof(Patch_WebRequest_Create_Uri));
            harmony.PatchAll(typeof(Patch_UnityWebRequest_SendWebRequest));
            harmony.PatchAll(typeof(Patch_HttpClient_SendAsync));
            harmony.PatchAll(typeof(Patch_Dns_GetHostAddresses));
            harmony.PatchAll(typeof(Patch_Dns_GetHostEntry));
            harmony.PatchAll(typeof(Patch_TcpClient_Connect));
            harmony.PatchAll(typeof(Patch_TcpClient_ConnectAsync));
            harmony.PatchAll(typeof(Patch_Socket_Connect));
            harmony.PatchAll(typeof(Patch_Assembly_Load_Bytes));
            harmony.PatchAll(typeof(Patch_Assembly_Load_Bytes_Symbols));
            harmony.PatchAll(typeof(Patch_Process_Start_Info));
            harmony.PatchAll(typeof(Patch_Process_Start_String));
            harmony.PatchAll(typeof(Patch_Process_Start_String_Args));

            var unpatchPrefix = new HarmonyMethod(AccessTools.Method(typeof(Patch_Harmony_Unpatch), "Prefix"));
            var unpatchAllNoArgs = AccessTools.Method(typeof(Harmony), nameof(Harmony.UnpatchAll), Type.EmptyTypes);
            if (unpatchAllNoArgs != null) harmony.Patch(unpatchAllNoArgs, prefix: new HarmonyMethod(AccessTools.Method(typeof(Patch_Harmony_Unpatch), "BlockAll")));
            var mUnpatchAll = AccessTools.Method(typeof(Harmony), nameof(Harmony.UnpatchAll), new[] { typeof(string) });
            if (mUnpatchAll != null) harmony.Patch(mUnpatchAll, prefix: unpatchPrefix);
            var mUnpatchId = AccessTools.Method(typeof(Harmony), "UnpatchID", new[] { typeof(string) });
            if (mUnpatchId != null) harmony.Patch(mUnpatchId, prefix: unpatchPrefix);

            AppDomain.CurrentDomain.AssemblyLoad += OnAssemblyLoaded;

            ScanPluginsFolder();

            if (plugin != null && !string.IsNullOrWhiteSpace(RemoteListUrl))
                plugin.StartCoroutine(FetchRemoteList());
        }

        private static string Unxor(string b64)
        {
            var raw = Convert.FromBase64String(b64);
            for (int i = 0; i < raw.Length; i++) raw[i] ^= 0x5A;
            return Encoding.UTF8.GetString(raw);
        }

        private static IEnumerator FetchRemoteList()
        {
            using var req = UnityWebRequest.Get(RemoteListUrl);
            yield return req.SendWebRequest();
            if (req.result != UnityWebRequest.Result.Success)
            {
                logger.LogWarning("couldn't grab remote list: " + req.error);
                yield break;
            }

            var body = req.downloadHandler.text;
            if (!string.IsNullOrEmpty(Paths.ConfigPath))
            {
                try
                {
                    Directory.CreateDirectory(Paths.ConfigPath);
                    File.WriteAllText(Path.Combine(Paths.ConfigPath, "AntiIAuth.cache.txt"), body);
                }
                catch { }
            }

            if (ParseList(body)) ScanPluginsFolder();
        }

        private static bool ParseList(string text)
        {
            if (string.IsNullOrWhiteSpace(text)) return false;

            bool rescan = false;
            string section = "";
            var lines = text.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);

            lock (listLock)
            {
                foreach (var raw in lines)
                {
                    var line = raw.Trim();
                    if (line.Length == 0 || line[0] == '#') continue;

                    if (line[0] == '[' && line[line.Length - 1] == ']')
                    {
                        section = line.Substring(1, line.Length - 2).Trim().ToLowerInvariant();
                        continue;
                    }

                    if (section == "domains") BlockedDomains.Add(line);
                    else if (section == "keywords" && QuarantineKeywords.Add(line)) rescan = true;
                    else if (section == "network_only") NetworkOnlyKeywords.Add(line);
                    else if (section == "hashes" && BlockedHashes.Add(line)) rescan = true;
                }
            }

            return rescan;
        }

        public static bool IsHostBlocked(string host)
        {
            if (string.IsNullOrWhiteSpace(host)) return false;
            var h = host.Trim();

            lock (listLock)
            {
                foreach (var d in BlockedDomains)
                    if (string.Equals(h, d, StringComparison.OrdinalIgnoreCase) || h.EndsWith("." + d, StringComparison.OrdinalIgnoreCase))
                        return true;
            }
            return false;
        }

        public static bool IsUrlBlocked(string url)
        {
            if (string.IsNullOrWhiteSpace(url)) return false;
            if (string.Equals(url, RemoteListUrl, StringComparison.OrdinalIgnoreCase)) return false;

            if (Uri.TryCreate(url, UriKind.Absolute, out var uri))
            {
                if (IsHostBlocked(uri.Host)) return true;
            }
            else
            {
                lock (listLock)
                {
                    foreach (var d in BlockedDomains)
                        if (url.IndexOf(d, StringComparison.OrdinalIgnoreCase) >= 0) return true;
                }
            }

            lock (listLock)
            {
                foreach (var k in QuarantineKeywords)
                    if (url.IndexOf(k, StringComparison.OrdinalIgnoreCase) >= 0) return true;
                foreach (var k in NetworkOnlyKeywords)
                    if (url.IndexOf(k, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            return false;
        }

        private static bool IsCmdBlocked(string file, string args)
        {
            var cmd = $"{file} {args}".Trim();
            if (cmd.Length == 0) return false;

            lock (listLock)
            {
                foreach (var d in BlockedDomains)
                    if (cmd.IndexOf(d, StringComparison.OrdinalIgnoreCase) >= 0) return true;
                foreach (var k in QuarantineKeywords)
                    if (cmd.IndexOf(k, StringComparison.OrdinalIgnoreCase) >= 0) return true;
                foreach (var k in NetworkOnlyKeywords)
                    if (cmd.IndexOf(k, StringComparison.OrdinalIgnoreCase) >= 0) return true;
            }
            return false;
        }

        private static void OnAssemblyLoaded(object sender, AssemblyLoadEventArgs args)
        {
            try
            {
                var asm = args?.LoadedAssembly;
                if (asm == null || asm.IsDynamic) return;

                var loc = asm.Location;
                if (!string.IsNullOrEmpty(loc) && File.Exists(loc))
                {
                    if (!string.Equals(loc, Assembly.GetExecutingAssembly().Location, StringComparison.OrdinalIgnoreCase) && ScanFile(loc))
                    {
                        Application.Quit();
                        Environment.Exit(0);
                    }
                    return;
                }

                var name = asm.FullName ?? "";
                lock (listLock)
                {
                    foreach (var k in QuarantineKeywords)
                        if (name.IndexOf(k, StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            logger.LogWarning($"blocked injected assembly '{name}' ({k})");
                            Application.Quit();
                            Environment.Exit(0);
                        }
                }
            }
            catch { }
        }

        private static void ScanPluginsFolder()
        {
            try
            {
                if (!Directory.Exists(Paths.PluginPath)) return;

                var dlls = Directory.GetFiles(Paths.PluginPath, "*.dll", SearchOption.AllDirectories);
                var selfPath = Assembly.GetExecutingAssembly().Location;
                bool found = false;

                foreach (var dll in dlls)
                {
                    if (string.Equals(dll, selfPath, StringComparison.OrdinalIgnoreCase)) continue;
                    if (ScanFile(dll)) found = true;
                }

                if (found)
                {
                    Application.Quit();
                    Environment.Exit(0);
                }
            }
            catch (Exception e)
            {
                logger.LogError("scan error: " + e.Message);
            }
        }

        private static bool ScanFile(string path)
        {
            try
            {
                var bytes = File.ReadAllBytes(path);
                if (MatchesMalware(bytes, out var hit))
                {
                    logger.LogWarning($"flagged {Path.GetFileName(path)} ({hit})");
                    try
                    {
                        var badPath = path + ".virus";
                        if (File.Exists(badPath)) File.Delete(badPath);
                        File.Move(path, badPath);

                        var txtPath = Path.Combine(Path.GetDirectoryName(path), "READ_THIS_VIRUS_FOUND.txt");
                        var line = $"Quarantined: {Path.GetFileName(path)} ({hit}){Environment.NewLine}";
                        if (!File.Exists(txtPath))
                            File.WriteAllText(txtPath, "Flagged DLLs have been renamed to .virus by AntiIAuth. Delete them before opening Gorilla Tag again." + Environment.NewLine + line);
                        else
                            File.AppendAllText(txtPath, line);
                    }
                    catch (Exception ex)
                    {
                        logger.LogError("quarantine failed: " + ex.Message);
                    }
                    return true;
                }
            }
            catch { }
            return false;
        }

        private static bool MatchesMalware(byte[] data, out string hit)
        {
            hit = null;
            List<string> hashes, keywords, domains;
            lock (listLock)
            {
                hashes = new List<string>(BlockedHashes);
                keywords = new List<string>(QuarantineKeywords);
                domains = new List<string>(BlockedDomains);
            }

            if (hashes.Count > 0)
            {
                using var sha = SHA256.Create();
                var fileHash = BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
                foreach (var h in hashes)
                    if (string.Equals(fileHash, h, StringComparison.OrdinalIgnoreCase))
                    {
                        hit = "sha256 " + fileHash;
                        return true;
                    }
            }

            foreach (var kw in keywords)
            {
                var low = kw.ToLowerInvariant();
                if (HasPattern(data, Encoding.UTF8.GetBytes(low), true, false) ||
                    HasPattern(data, Encoding.Unicode.GetBytes(low), true, true))
                {
                    hit = kw;
                    return true;
                }

                var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(low)).TrimEnd('=');
                if (b64.Length >= 8 && HasPattern(data, Encoding.ASCII.GetBytes(b64), false, false))
                {
                    hit = "b64:" + kw;
                    return true;
                }
            }

            foreach (var d in domains)
            {
                var b64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(d.ToLowerInvariant())).TrimEnd('=');
                if (b64.Length >= 8 && HasPattern(data, Encoding.ASCII.GetBytes(b64), false, false))
                {
                    hit = "b64:" + d;
                    return true;
                }
            }

            return false;
        }

        private static bool HasPattern(byte[] data, byte[] needle, bool ignoreAsciiCase, bool utf16)
        {
            int step = utf16 ? 2 : 1;
            int max = data.Length - needle.Length;
            for (int i = 0; i <= max; i++)
            {
                bool ok = true;
                for (int j = 0; j < needle.Length; j += step)
                {
                    byte b = data[i + j];
                    if (ignoreAsciiCase && b >= 65 && b <= 90) b = (byte)(b | 0x20);
                    if (b != needle[j] || (utf16 && data[i + j + 1] != needle[j + 1]))
                    {
                        ok = false;
                        break;
                    }
                }
                if (ok) return true;
            }
            return false;
        }

        [HarmonyPatch(typeof(WebRequest), nameof(WebRequest.Create), new[] { typeof(string) })]
        internal class Patch_WebRequest_Create_String
        {
            static bool Prefix(string requestUriString)
            {
                if (IsUrlBlocked(requestUriString)) throw new WebException("Blocked by AntiIAuth");
                return true;
            }
        }

        [HarmonyPatch(typeof(WebRequest), nameof(WebRequest.Create), new[] { typeof(Uri) })]
        internal class Patch_WebRequest_Create_Uri
        {
            static bool Prefix(Uri requestUri)
            {
                if (requestUri != null && IsUrlBlocked(requestUri.ToString())) throw new WebException("Blocked by AntiIAuth");
                return true;
            }
        }

        [HarmonyPatch(typeof(UnityWebRequest), nameof(UnityWebRequest.SendWebRequest))]
        internal class Patch_UnityWebRequest_SendWebRequest
        {
            static bool Prefix(UnityWebRequest __instance)
            {
                if (__instance != null && IsUrlBlocked(__instance.url)) __instance.Abort();
                return true;
            }
        }

        [HarmonyPatch(typeof(HttpClient), nameof(HttpClient.SendAsync), new[] { typeof(HttpRequestMessage), typeof(HttpCompletionOption), typeof(CancellationToken) })]
        internal class Patch_HttpClient_SendAsync
        {
            static bool Prefix(HttpRequestMessage request, ref Task<HttpResponseMessage> __result)
            {
                if (request?.RequestUri != null && IsUrlBlocked(request.RequestUri.ToString()))
                {
                    __result = Task.FromException<HttpResponseMessage>(new HttpRequestException("Blocked by AntiIAuth"));
                    return false;
                }
                return true;
            }
        }

        [HarmonyPatch(typeof(Dns), nameof(Dns.GetHostAddresses), new[] { typeof(string) })]
        internal class Patch_Dns_GetHostAddresses
        {
            static bool Prefix(string hostNameOrAddress)
            {
                if (IsHostBlocked(hostNameOrAddress)) throw new SocketException((int)SocketError.HostNotFound);
                return true;
            }
        }

        [HarmonyPatch(typeof(Dns), nameof(Dns.GetHostEntry), new[] { typeof(string) })]
        internal class Patch_Dns_GetHostEntry
        {
            static bool Prefix(string hostNameOrAddress)
            {
                if (IsHostBlocked(hostNameOrAddress)) throw new SocketException((int)SocketError.HostNotFound);
                return true;
            }
        }

        [HarmonyPatch(typeof(TcpClient), nameof(TcpClient.Connect), new[] { typeof(string), typeof(int) })]
        internal class Patch_TcpClient_Connect
        {
            static bool Prefix(string hostname)
            {
                if (IsHostBlocked(hostname)) throw new SocketException((int)SocketError.ConnectionRefused);
                return true;
            }
        }

        [HarmonyPatch(typeof(TcpClient), nameof(TcpClient.ConnectAsync), new[] { typeof(string), typeof(int) })]
        internal class Patch_TcpClient_ConnectAsync
        {
            static bool Prefix(string host, ref Task __result)
            {
                if (IsHostBlocked(host))
                {
                    __result = Task.FromException(new SocketException((int)SocketError.ConnectionRefused));
                    return false;
                }
                return true;
            }
        }

        [HarmonyPatch(typeof(Socket), nameof(Socket.Connect), new[] { typeof(EndPoint) })]
        internal class Patch_Socket_Connect
        {
            static bool Prefix(EndPoint remoteEP)
            {
                if (remoteEP is DnsEndPoint dns && IsHostBlocked(dns.Host))
                    throw new SocketException((int)SocketError.ConnectionRefused);
                if (remoteEP is IPEndPoint ip && IsHostBlocked(ip.Address.ToString()))
                    throw new SocketException((int)SocketError.ConnectionRefused);
                return true;
            }
        }

        private static void CheckAssemblyLoad(byte[] rawAssembly)
        {
            if (rawAssembly != null && MatchesMalware(rawAssembly, out var hit))
            {
                logger.LogWarning("blocked Assembly.Load: " + hit);
                throw new BadImageFormatException("Blocked by AntiIAuth");
            }
        }

        private static void CheckProcessStart(string fileName, string arguments)
        {
            if (IsCmdBlocked(fileName, arguments))
            {
                logger.LogWarning("blocked Process.Start: " + fileName);
                throw new InvalidOperationException("Blocked by AntiIAuth");
            }
        }

        [HarmonyPatch(typeof(Assembly), nameof(Assembly.Load), new[] { typeof(byte[]) })]
        internal class Patch_Assembly_Load_Bytes
        {
            static bool Prefix(byte[] rawAssembly)
            {
                CheckAssemblyLoad(rawAssembly);
                return true;
            }
        }

        [HarmonyPatch(typeof(Assembly), nameof(Assembly.Load), new[] { typeof(byte[]), typeof(byte[]) })]
        internal class Patch_Assembly_Load_Bytes_Symbols
        {
            static bool Prefix(byte[] rawAssembly)
            {
                CheckAssemblyLoad(rawAssembly);
                return true;
            }
        }

        [HarmonyPatch(typeof(Process), nameof(Process.Start), new[] { typeof(ProcessStartInfo) })]
        internal class Patch_Process_Start_Info
        {
            static bool Prefix(ProcessStartInfo startInfo)
            {
                if (startInfo != null) CheckProcessStart(startInfo.FileName, startInfo.Arguments);
                return true;
            }
        }

        [HarmonyPatch(typeof(Process), nameof(Process.Start), new[] { typeof(string) })]
        internal class Patch_Process_Start_String
        {
            static bool Prefix(string fileName)
            {
                CheckProcessStart(fileName, null);
                return true;
            }
        }

        [HarmonyPatch(typeof(Process), nameof(Process.Start), new[] { typeof(string), typeof(string) })]
        internal class Patch_Process_Start_String_Args
        {
            static bool Prefix(string fileName, string arguments)
            {
                CheckProcessStart(fileName, arguments);
                return true;
            }
        }

        internal class Patch_Harmony_Unpatch
        {
            static bool BlockAll()
            {
                logger.LogWarning("blocked attempt to unpatch all Harmony patches");
                return false;
            }

            static bool Prefix(string harmonyID)
            {
                if (string.IsNullOrEmpty(harmonyID) || harmonyID.StartsWith("antiiauth.protection.", StringComparison.OrdinalIgnoreCase))
                {
                    logger.LogWarning("blocked attempt to unpatch AntiIAuth");
                    return false;
                }
                return true;
            }
        }
    }
}
