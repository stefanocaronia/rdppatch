/*
 *  Multiple RDP Patcher v1.8 - Windows 11 Pro x64
 */

using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.ServiceProcess;

namespace RdpPatch;

internal static class RdpPatch
{
    private const string AppVersion = "1.8";
    private const string TargetServiceName = "TermService";
    private const string AdministratorsSid = "*S-1-5-32-544";
    private static readonly TimeSpan ServiceTimeout = TimeSpan.FromSeconds(30);

    /*
     * termsrv.dll patch definitions. Each entry pairs a unique byte signature with
     * its replacement (equal length). The patcher applies every entry whose signature
     * is found exactly once, so several Windows builds are supported without any
     * version detection: a signature either matches or it doesn't. The file version
     * is only shown for information.
     *
     * Windows 11 24H2 (build 26100.9818+) split the old single "session limit" check
     * into three separate sites:
     *   - DefPolicy:  jne -> jmp  (bypasses the "max sessions reached" error 0xD00A0013)
     *   - LocalOnly:  je  -> jmp  (bypasses the "local only" restriction)
     *   - SingleUser: 01  -> 00   (sets fSingleSessionPerUser = 0)
     *
     * Older builds still use a single classic pattern:
     *   - SessionLimit (24H2 pre-9818) and SessionLimitPre24H2 (Windows 8.1/10/11 up
     *     to 23H2), the latter with the jz displacement masked out.
     */
    private sealed record BytePatch(string Id, string AppliesTo, byte[] Find, byte[] Replace, byte[]? Mask = null);

    private static readonly BytePatch[] KnownPatches =
    [
        new BytePatch(
            "DefPolicy",
            "Windows 11 24H2 (26100.9818+)",
            [0x44, 0x8B, 0x87, 0x3C, 0x06, 0x00, 0x00, 0x44, 0x8B, 0x8F, 0x38, 0x06, 0x00, 0x00, 0x45, 0x3B, 0xC1, 0x75],
            [0x44, 0x8B, 0x87, 0x3C, 0x06, 0x00, 0x00, 0x44, 0x8B, 0x8F, 0x38, 0x06, 0x00, 0x00, 0x45, 0x3B, 0xC1, 0xEB]),

        new BytePatch(
            "LocalOnly",
            "Windows 11 24H2 (26100.9818+)",
            [0x85, 0xC0, 0x78, 0x4A, 0x83, 0x7D, 0x38, 0x00, 0x74],
            [0x85, 0xC0, 0x78, 0x4A, 0x83, 0x7D, 0x38, 0x00, 0xEB]),

        new BytePatch(
            "SingleUser",
            "Windows 11 24H2 (26100.9818+)",
            [0x89, 0x7D, 0x28, 0x44, 0x8D, 0x77, 0x01, 0x44, 0x89, 0x32],
            [0x89, 0x7D, 0x28, 0x44, 0x8D, 0x77, 0x00, 0x44, 0x89, 0x32]),

        new BytePatch(
            "SessionLimit",
            "Windows 11 24H2 (pre-26100.9818)",
            [0x8B, 0x81, 0x38, 0x06, 0x00, 0x00, 0x39, 0x81, 0x3C, 0x06, 0x00, 0x00, 0x75],
            [0xB8, 0x00, 0x01, 0x00, 0x00, 0x89, 0x81, 0x38, 0x06, 0x00, 0x00, 0x90, 0xEB]),

        // Windows 8.1/10/11 pre-24H2: single classic check. The jz displacement
        // (last 4 bytes) varies per build, hence the mask.
        new BytePatch(
            "SessionLimitPre24H2",
            "Windows 8.1/10/11 (pre-24H2)",
            [0x39, 0x81, 0x3C, 0x06, 0x00, 0x00, 0x0F, 0x84, 0x00, 0x00, 0x00, 0x00],
            [0xB8, 0x00, 0x01, 0x00, 0x00, 0x89, 0x81, 0x38, 0x06, 0x00, 0x00, 0x90],
            [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00])
    ];

    /*
     * SLInit (Software Licensing) hook. Windows 24H2 gates multi-session RDP not only
     * through the hardcoded checks above, but also through the licensing layer:
     * CSLQuery::Initialize queries the Software Licensing service and populates a set
     * of global flags (bServerSku, lMaxUserSessions, bRemoteConnAllowed, ...). On a
     * client SKU these report "1 concurrent session", so the checks alone are not enough.
     *
     * We replace the whole CSLQuery::Initialize body with a tiny stub that writes
     * "server-like" values straight into those globals and returns S_OK, without ever
     * calling the real licensing service. The stub is located dynamically from the
     * lazy-init wrapper signature below, so it survives the globals shifting between
     * builds.
     */
    private const int SlMaxUserSessions = 4;

    // Lazy-init wrapper around CSLQuery::Initialize:
    //   mov ebx, 0x80070057 ; jmp ; cmp [rip+disp32], ebx ; jne ; call CSLQuery::Initialize
    // The cmp's disp32 yields bInitialized, the call's rel32 yields CSLQuery::Initialize.
    private static readonly byte[] SlInitSignature =
    [
        0xBB, 0x57, 0x00, 0x07, 0x80,
        0xE9, 0x00, 0x00, 0x00, 0x00,
        0x39, 0x1D, 0x00, 0x00, 0x00, 0x00,
        0x75, 0x00,
        0xE8, 0x00, 0x00, 0x00, 0x00
    ];

    private static readonly byte[] SlInitMask =
    [
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0x00, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0x00, 0x00, 0x00, 0xFF,
        0xFF, 0x00,
        0xFF, 0x00, 0x00, 0x00, 0xFF
    ];

    /// <summary>
    /// Run from an elevated command line to apply the patch, or use --check to inspect termsrv.dll without changes.
    /// </summary>
    private static async Task<int> Main(string[] args)
    {
        bool checkOnly = false;
        bool disableColor = false;
        bool showHelp = false;
        bool skipSfc = false;
        string? filePath = null;
        string? unknownArg = null;

        foreach (string arg in args)
        {
            string lower = arg.ToLowerInvariant();
            if (lower.StartsWith("--file=", StringComparison.Ordinal))
            {
                filePath = arg["--file=".Length..];
                continue;
            }

            switch (lower)
            {
                case "--check":
                case "-c":
                case "--dry-run":
                    checkOnly = true;
                    break;
                case "--no-sfc":
                    skipSfc = true;
                    break;
                case "--no-color":
                    disableColor = true;
                    break;
                case "--help":
                case "-h":
                case "/?":
                    showHelp = true;
                    break;
                default:
                    unknownArg ??= arg;
                    break;
            }
        }

        ConsoleUi.Initialize(disableColor);
        ConsoleUi.Banner("RdpPatch", AppVersion, "Windows 11 x64 termsrv.dll patcher");

        if (unknownArg is not null)
        {
            Console.WriteLine();
            ConsoleUi.Error($"Unknown argument: {unknownArg}");
            ConsoleUi.PrintUsage();
            return 1;
        }

        if (showHelp)
        {
            ConsoleUi.PrintUsage();
            return 0;
        }

        string systemPath = Environment.SystemDirectory;
        string systemFile = Path.Combine(systemPath, "termsrv.dll");

        // --file overrides the inspected file for read-only checks only; applying
        // always targets the real system file (SFC/takeown/install are system ops).
        string inspectFile = checkOnly && filePath is not null ? filePath : systemFile;

        if (!File.Exists(inspectFile))
        {
            Console.WriteLine();
            ConsoleUi.Error($"File not found: {inspectFile}");
            Console.WriteLine();
            return 1;
        }

        if (!checkOnly && filePath is not null)
        {
            ConsoleUi.Warning("--file is ignored when applying; the system termsrv.dll is patched.");
        }

        string fileVersion = FileVersionInfo.GetVersionInfo(inspectFile).FileVersion ?? "unknown";
        bool isAdmin = IsAdministrator();

        ConsoleUi.KeyValue("Target", inspectFile, ConsoleColor.White);
        ConsoleUi.KeyValue("Version", fileVersion, ConsoleColor.Cyan);
        ConsoleUi.KeyValue("Mode", checkOnly ? "Check (read-only)" : "Apply patch", checkOnly ? ConsoleColor.Cyan : ConsoleColor.Yellow);
        ConsoleUi.KeyValue("Privileges", isAdmin ? "Administrator" : "Standard user", isAdmin ? ConsoleColor.Green : ConsoleColor.Yellow);
        ConsoleUi.Divider();

        if (checkOnly)
        {
            return RunCheck(inspectFile, fileVersion);
        }

        if (!isAdmin)
        {
            Console.WriteLine();
            ConsoleUi.Error("Administrator privileges are required to modify termsrv.dll.");
            ConsoleUi.Hint("Run from an elevated terminal, or use 'rdpp --check' for a read-only inspection.");
            Console.WriteLine();
            return 1;
        }

        string userDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string workingPath = Path.Combine(userDir, ".rdppatch");
        string workingFile = Path.Combine(workingPath, "termsrv.dll");
        string backupFile = Path.Combine(systemPath, "termsrv.dll.bak");

        try
        {
            Directory.CreateDirectory(workingPath);

            ConsoleUi.Section(1, 5, "Restoring original termsrv.dll");
            if (skipSfc)
            {
                ConsoleUi.Info("SFC restore skipped (--no-sfc).");
            }
            else
            {
                await ConsoleUi.RunWithSpinnerAsync(
                    "Running SFC scan on termsrv.dll",
                    () => ExecuteRawAsync("sfc.exe", $"/scanfile=\"{systemFile}\""));
            }

            fileVersion = FileVersionInfo.GetVersionInfo(systemFile).FileVersion ?? "unknown";

            ConsoleUi.Section(2, 5, "Analyzing and patching working copy");
            File.Copy(systemFile, workingFile, overwrite: true);
            ConsoleUi.Info($"Working copy created: {workingFile}");

            byte[] fileBytes = await File.ReadAllBytesAsync(workingFile);
            List<PatchAnalysis> analysis = AnalyzePatches(fileBytes);
            SLInitAnalysis slInit = AnalyzeSLInit(fileBytes);

            // Abort on any ambiguity (byte patches or SLInit) before touching anything.
            bool ambiguous = false;
            foreach (PatchAnalysis a in analysis.Where(static a => a.State == PatchState.Ambiguous))
            {
                ConsoleUi.Error($"{a.Patch.Id}: expected 1 signature match, found {a.MatchCount}. Aborting for safety.");
                ambiguous = true;
            }

            if (slInit.State == SLInitState.Ambiguous)
            {
                ConsoleUi.Error($"SLInit: expected 1 target, found {slInit.MatchCount}. Aborting for safety.");
                ambiguous = true;
            }

            if (ambiguous)
            {
                Console.WriteLine();
                return 1;
            }

            int appliedCount = 0;
            int alreadyCount = 0;

            foreach (PatchAnalysis a in analysis)
            {
                switch (a.State)
                {
                    case PatchState.Compatible:
                        a.Patch.Replace.CopyTo(fileBytes, a.Offset);
                        appliedCount++;
                        ConsoleUi.Success($"{a.Patch.Id}: patched at offset 0x{a.Offset:X}.");
                        break;
                    case PatchState.AlreadyPatched:
                        alreadyCount++;
                        ConsoleUi.Success($"{a.Patch.Id}: already patched at offset 0x{a.Offset:X}.");
                        break;
                    default:
                        ConsoleUi.Detail($"{a.Patch.Id}: not present ({a.Patch.AppliesTo}).");
                        break;
                }
            }

            switch (slInit.State)
            {
                case SLInitState.Compatible:
                    byte[] stub = BuildSLInitStub(slInit.StubOffset, slInit.GlobalsOffset);
                    stub.CopyTo(fileBytes, slInit.StubOffset);
                    appliedCount++;
                    ConsoleUi.Success($"SLInit: patched CSLQuery::Initialize at offset 0x{slInit.StubOffset:X} (max {SlMaxUserSessions} sessions).");
                    break;
                case SLInitState.AlreadyPatched:
                    alreadyCount++;
                    ConsoleUi.Success($"SLInit: already patched at offset 0x{slInit.StubOffset:X}.");
                    break;
                default:
                    ConsoleUi.Detail("SLInit: not present (licensing hook signature not found).");
                    break;
            }

            if (appliedCount == 0 && alreadyCount == 0)
            {
                ConsoleUi.Error($"Patch not applied: no known pattern found in termsrv.dll ({fileVersion}).");
                ConsoleUi.Hint("Windows updates may change termsrv.dll byte patterns.");
                Console.WriteLine();
                return 1;
            }

            if (appliedCount == 0)
            {
                ConsoleUi.Success("termsrv.dll is already patched; no changes needed.");
                Console.WriteLine();
                return 0;
            }

            await File.WriteAllBytesAsync(workingFile, fileBytes);
            ConsoleUi.Success($"Working copy updated: {appliedCount} patch(es) applied.");

            ConsoleUi.Section(3, 5, "Updating file ownership and permissions");
            await ConsoleUi.RunWithSpinnerAsync(
                "Taking ownership of termsrv.dll",
                () => ExecuteAsync("takeown.exe", ["/F", systemFile, "/A"]));
            await ConsoleUi.RunWithSpinnerAsync(
                "Granting Administrators full control",
                () => ExecuteAsync("icacls.exe", [systemFile, "/grant", $"{AdministratorsSid}:F"]));

            if (File.Exists(backupFile))
            {
                await ConsoleUi.RunWithSpinnerAsync(
                    "Preparing existing backup file",
                    async () =>
                    {
                        await ExecuteAsync("takeown.exe", ["/F", backupFile, "/A"]);
                        await ExecuteAsync("icacls.exe", [backupFile, "/grant", $"{AdministratorsSid}:F"]);
                        File.SetAttributes(backupFile, FileAttributes.Normal);
                    });
            }

            List<string> stoppedServices = [];
            ReplaceResult replaceResult;
            try
            {
                ConsoleUi.Section(4, 5, $"Stopping {TargetServiceName}");
                stoppedServices = await StopServiceTreeAsync(TargetServiceName);

                ConsoleUi.Section(5, 5, "Installing patched termsrv.dll");
                ReportProcessesHoldingFile(systemFile);
                replaceResult = ReplaceSystemFileWithRollback(systemFile, backupFile, workingFile);
            }
            finally
            {
                if (stoppedServices.Count > 0)
                {
                    Console.WriteLine();
                    ConsoleUi.Info("Restarting stopped services...");
                    await RestartServicesAsync(stoppedServices);
                }
            }

            Console.WriteLine();
            ConsoleUi.Info("Ensuring RDP service is running...");
            await EnsureServiceRunningAsync(TargetServiceName);

            Console.WriteLine();
            ConsoleUi.Divider();
            if (replaceResult == ReplaceResult.PendingReboot)
            {
                ConsoleUi.Success("Patch staged: reboot now to complete the installation.");
                ConsoleUi.Hint("After rebooting, run 'rdpp --check' to verify the patch survived.");
            }
            else
            {
                ConsoleUi.Success("Patch applied successfully.");
                ConsoleUi.Hint($"Backup saved to: {backupFile}");
            }

            Console.WriteLine();
            return 0;
        }
        catch (CommandExecutionException ex)
        {
            Console.WriteLine();
            ConsoleUi.Error(ex.Message);
            if (!string.IsNullOrWhiteSpace(ex.Details))
            {
                ConsoleUi.ErrorDetails(ex.Details);
            }

            Console.WriteLine();
            return 1;
        }
        catch (Exception ex)
        {
            Console.WriteLine();
            ConsoleUi.Error(ex.Message);
            Console.WriteLine();
            return 1;
        }
    }

    private static int RunCheck(string systemFile, string fileVersion)
    {
        Console.WriteLine();
        try
        {
            byte[] fileBytes = File.ReadAllBytes(systemFile);
            List<PatchAnalysis> analysis = AnalyzePatches(fileBytes);
            SLInitAnalysis slInit = AnalyzeSLInit(fileBytes);

            foreach (PatchAnalysis a in analysis)
            {
                switch (a.State)
                {
                    case PatchState.Compatible:
                        ConsoleUi.Success($"{a.Patch.Id}: compatible, would patch at offset 0x{a.Offset:X}.");
                        break;
                    case PatchState.AlreadyPatched:
                        ConsoleUi.Success($"{a.Patch.Id}: already patched at offset 0x{a.Offset:X}.");
                        break;
                    case PatchState.Ambiguous:
                        ConsoleUi.Warning($"{a.Patch.Id}: ambiguous, found {a.MatchCount} matches.");
                        break;
                    default:
                        ConsoleUi.Detail($"{a.Patch.Id}: not present ({a.Patch.AppliesTo}).");
                        break;
                }
            }

            switch (slInit.State)
            {
                case SLInitState.Compatible:
                    ConsoleUi.Success($"SLInit: compatible, would patch CSLQuery::Initialize at offset 0x{slInit.StubOffset:X}.");
                    break;
                case SLInitState.AlreadyPatched:
                    ConsoleUi.Success($"SLInit: already patched at offset 0x{slInit.StubOffset:X}.");
                    break;
                case SLInitState.Ambiguous:
                    ConsoleUi.Warning($"SLInit: ambiguous, found {slInit.MatchCount} distinct targets.");
                    break;
                default:
                    ConsoleUi.Detail("SLInit: not present (licensing hook signature not found).");
                    break;
            }

            bool anyCompatible = analysis.Any(static a => a.State == PatchState.Compatible) || slInit.State == SLInitState.Compatible;
            bool anyPatched = analysis.Any(static a => a.State == PatchState.AlreadyPatched) || slInit.State == SLInitState.AlreadyPatched;
            bool anyAmbiguous = analysis.Any(static a => a.State == PatchState.Ambiguous) || slInit.State == SLInitState.Ambiguous;

            Console.WriteLine();
            if (anyAmbiguous)
            {
                ConsoleUi.Warning($"Inspection ambiguous for termsrv.dll ({fileVersion}).");
                return 1;
            }

            if (anyCompatible || anyPatched)
            {
                ConsoleUi.Success($"termsrv.dll ({fileVersion}) is supported. No changes made.");
                return 0;
            }

            ConsoleUi.Error($"Incompatible: no known pattern found in termsrv.dll ({fileVersion}).");
            ConsoleUi.Hint("Windows updates may change termsrv.dll byte patterns.");
            return 1;
        }
        catch (Exception ex)
        {
            ConsoleUi.Error($"Failed to inspect termsrv.dll: {ex.Message}");
            Console.WriteLine();
            return 1;
        }
    }

    private static void ReportProcessesHoldingFile(string filePath)
    {
        try
        {
            List<string> holders = [];
            foreach (Process process in Process.GetProcesses())
            {
                try
                {
                    foreach (ProcessModule module in process.Modules)
                    {
                        if (string.Equals(module.FileName, filePath, StringComparison.OrdinalIgnoreCase))
                        {
                            holders.Add($"{process.ProcessName} (PID {process.Id})");
                            break;
                        }
                    }
                }
                catch
                {
                    // Access denied (protected process) or process exited — skip.
                }
            }

            if (holders.Count > 0)
            {
                ConsoleUi.Warning("termsrv.dll is still loaded by:");
                foreach (string holder in holders)
                {
                    ConsoleUi.Detail(holder);
                }
            }
            else
            {
                ConsoleUi.Detail("No process currently has termsrv.dll loaded.");
            }
        }
        catch
        {
            // Diagnostics are best-effort and never fail the patch.
        }
    }

    private enum ReplaceResult
    {
        Installed,
        PendingReboot
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool MoveFileEx(string existingFileName, string newFileName, int flags);

    private const int MoveFileReplaceExisting = 0x1;
    private const int MoveFileDelayUntilReboot = 0x4;

    private static ReplaceResult ReplaceSystemFileWithRollback(string systemFile, string backupFile, string workingFile)
    {
        bool movedOriginal = false;

        try
        {
            ConsoleUi.Detail($"Backing up {systemFile} -> {backupFile}");
            RetryFileOperation(() => File.Move(systemFile, backupFile, overwrite: true));
            movedOriginal = true;
        }
        catch (IOException)
        {
            // Even renaming is blocked: Windows Resource Protection is actively
            // protecting termsrv.dll. Schedule a boot-time swap instead.
            ConsoleUi.Warning("Direct replacement blocked by Windows file protection.");
            QueueBootTimeReplacement(systemFile, backupFile, workingFile);
            return ReplaceResult.PendingReboot;
        }

        try
        {
            ConsoleUi.Detail($"Installing {workingFile} -> {systemFile}");
            RetryFileOperation(() => File.Copy(workingFile, systemFile, overwrite: true));
            ConsoleUi.Success("Replaced termsrv.dll");
            return ReplaceResult.Installed;
        }
        catch (IOException)
        {
            // Windows re-created the protected file right after the rename
            // (component-store self-repair), so an immediate copy can never win.
            ConsoleUi.Warning("Windows re-created termsrv.dll (component-store self-repair).");
            QueueBootTimeReplacement(systemFile, backupFile, workingFile);
            return ReplaceResult.PendingReboot;
        }
        catch
        {
            // Non-sharing failure: restore the original before reporting.
            if (movedOriginal && !File.Exists(systemFile) && File.Exists(backupFile))
            {
                try
                {
                    File.Move(backupFile, systemFile);
                    ConsoleUi.Warning("Rollback completed: original termsrv.dll restored.");
                }
                catch (Exception rollbackEx)
                {
                    ConsoleUi.Error($"CRITICAL: Rollback failed ({rollbackEx.Message}). Restore manually from {backupFile}.");
                }
            }

            throw;
        }
    }

    private static void QueueBootTimeReplacement(string systemFile, string backupFile, string workingFile)
    {
        // Stage the patched file under a name Windows Resource Protection does not watch.
        string stagedFile = systemFile + ".rdpp";
        File.Copy(workingFile, stagedFile, overwrite: true);
        ConsoleUi.Detail($"Staged patched file: {stagedFile}");

        // Queue the swap for the next boot: SMSS performs these renames before
        // services (and the component-store self-repair) start.
        if (!MoveFileEx(systemFile, backupFile, MoveFileReplaceExisting | MoveFileDelayUntilReboot))
        {
            throw new IOException($"Failed to schedule boot-time backup of {systemFile} (error {Marshal.GetLastWin32Error()}).");
        }

        if (!MoveFileEx(stagedFile, systemFile, MoveFileReplaceExisting | MoveFileDelayUntilReboot))
        {
            throw new IOException($"Failed to schedule boot-time install of {stagedFile} (error {Marshal.GetLastWin32Error()}).");
        }

        ConsoleUi.Success("Boot-time replacement scheduled (termsrv.dll and termsrv.dll.rdpp).");
    }

    private static void RetryFileOperation(Action operation)
    {
        const int maxAttempts = 5;
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                operation();
                return;
            }
            catch (IOException) when (attempt < maxAttempts)
            {
                // The RDP svchost may take a moment to release termsrv.dll after the
                // service tree is stopped. Retry briefly before giving up.
                Thread.Sleep(1000);
            }
        }
    }

    private static List<int> FindPatternOccurrences(ReadOnlySpan<byte> data, ReadOnlySpan<byte> pattern)
    {
        List<int> offsets = [];
        if (pattern.IsEmpty || data.Length < pattern.Length)
        {
            return offsets;
        }

        int start = 0;
        while (start <= data.Length - pattern.Length)
        {
            int relativeIndex = data[start..].IndexOf(pattern);
            if (relativeIndex < 0)
            {
                break;
            }

            int matchIndex = start + relativeIndex;
            offsets.Add(matchIndex);
            start = matchIndex + 1;
        }

        return offsets;
    }

    private enum PatchState
    {
        Missing,
        Compatible,
        Ambiguous,
        AlreadyPatched
    }

    private sealed record PatchAnalysis(BytePatch Patch, PatchState State, int Offset, int MatchCount);

    private static List<PatchAnalysis> AnalyzePatches(byte[] data)
    {
        List<PatchAnalysis> results = [];

        foreach (BytePatch patch in KnownPatches)
        {
            List<int> find = patch.Mask is null
                ? FindPatternOccurrences(data, patch.Find)
                : FindPatternMasked(data, patch.Find, patch.Mask);
            if (find.Count == 1)
            {
                results.Add(new PatchAnalysis(patch, PatchState.Compatible, find[0], 1));
            }
            else if (find.Count > 1)
            {
                results.Add(new PatchAnalysis(patch, PatchState.Ambiguous, find[0], find.Count));
            }
            else
            {
                List<int> already = FindPatternOccurrences(data, patch.Replace);
                results.Add(already.Count > 0
                    ? new PatchAnalysis(patch, PatchState.AlreadyPatched, already[0], already.Count)
                    : new PatchAnalysis(patch, PatchState.Missing, -1, 0));
            }
        }

        return results;
    }

    private enum SLInitState
    {
        Missing,
        Compatible,
        AlreadyPatched,
        Ambiguous
    }

    private sealed record SLInitAnalysis(SLInitState State, int StubOffset, int GlobalsOffset, int MatchCount);

    private static List<int> FindPatternMasked(ReadOnlySpan<byte> data, ReadOnlySpan<byte> pattern, ReadOnlySpan<byte> mask)
    {
        List<int> offsets = [];
        if (pattern.IsEmpty || pattern.Length != mask.Length || data.Length < pattern.Length)
        {
            return offsets;
        }

        int limit = data.Length - pattern.Length;
        for (int i = 0; i <= limit; i++)
        {
            bool match = true;
            for (int j = 0; j < pattern.Length; j++)
            {
                if (mask[j] != 0 && data[i + j] != pattern[j])
                {
                    match = false;
                    break;
                }
            }

            if (match)
            {
                offsets.Add(i);
            }
        }

        return offsets;
    }

    private static SLInitAnalysis AnalyzeSLInit(byte[] data)
    {
        List<int> matches = FindPatternMasked(data, SlInitSignature, SlInitMask);
        if (matches.Count == 0)
        {
            return new SLInitAnalysis(SLInitState.Missing, -1, -1, 0);
        }

        // Resolve every match and keep only distinct targets. Several wrappers may
        // share the same CSLQuery::Initialize / bInitialized pair, which is fine; only
        // genuinely different resolved targets are ambiguous.
        var targets = new HashSet<(int Stub, int Globals)>();
        foreach (int signatureOffset in matches)
        {
            // cmp [rip+disp32], ebx (6 bytes at signature+10): RIP base is the following byte.
            int disp32 = BitConverter.ToInt32(data, signatureOffset + 12);
            int globalsOffset = signatureOffset + 16 + disp32;   // bInitialized RVA

            // call rel32 (5 bytes at signature+18): RIP base is the following byte.
            int rel32 = BitConverter.ToInt32(data, signatureOffset + 19);
            int stubOffset = signatureOffset + 23 + rel32;        // CSLQuery::Initialize RVA

            if (stubOffset >= 0 && stubOffset + 2 <= data.Length && globalsOffset >= 0)
            {
                targets.Add((stubOffset, globalsOffset));
            }
        }

        if (targets.Count == 0)
        {
            return new SLInitAnalysis(SLInitState.Missing, -1, -1, 0);
        }

        if (targets.Count > 1)
        {
            return new SLInitAnalysis(SLInitState.Ambiguous, -1, -1, targets.Count);
        }

        (int stub, int globals) = targets.First();

        // Original function begins with "push rdi" (0x40); our stub begins with
        // "mov dword ptr [rip+disp32], imm32" (0xC7 0x05).
        bool alreadyPatched = data[stub] == 0xC7 && data[stub + 1] == 0x05;
        return new SLInitAnalysis(
            alreadyPatched ? SLInitState.AlreadyPatched : SLInitState.Compatible,
            stub,
            globals,
            1);
    }

    private static byte[] BuildSLInitStub(int stubOffset, int globalsOffset)
    {
        // (offset relative to bInitialized, value) — mirrors the rdpwrap "-SLInit" layout.
        (int Offset, uint Value)[] writes =
        [
            (0x00, 1),                          // bInitialized
            (0x04, 1),                          // bServerSku
            (0x08, (uint)SlMaxUserSessions),    // lMaxUserSessions
            (0x10, 1),                          // bAppServerAllowed
            (0x1C, 1),                          // bRemoteConnAllowed
            (0x20, 1),                          // bMultimonAllowed
            (0x28, 0),                          // ulMaxDebugSessions
            (0x2C, 1)                           // bFUSEnabled
        ];

        // Each write: mov dword ptr [rip+disp32], imm32  =>  C7 05 disp32 imm32  (10 bytes).
        // Offsets are RVAs, which equal file offsets in this DLL's sections.
        var stub = new List<byte>(writes.Length * 10 + 3);
        int position = 0;
        foreach ((int offset, uint value) in writes)
        {
            int targetRva = globalsOffset + offset;
            int nextInstructionRva = stubOffset + position + 10;
            int disp32 = targetRva - nextInstructionRva;

            stub.Add(0xC7);
            stub.Add(0x05);
            stub.AddRange(BitConverter.GetBytes(disp32));
            stub.AddRange(BitConverter.GetBytes(value));
            position += 10;
        }

        // xor eax, eax ; ret
        stub.Add(0x31);
        stub.Add(0xC0);
        stub.Add(0xC3);

        return stub.ToArray();
    }

    private static async Task<List<string>> StopServiceTreeAsync(string serviceName)
    {
        // Collect the service and every transitive dependent so the whole RDP service
        // group is stopped (a lingering dependent keeps termsrv.dll locked).
        List<string> tree = [];
        HashSet<string> visited = new(StringComparer.OrdinalIgnoreCase);

        void Collect(string name)
        {
            if (!visited.Add(name))
            {
                return;
            }

            tree.Add(name);

            try
            {
                using var controller = new ServiceController(name);
                foreach (ServiceController dependent in controller.DependentServices)
                {
                    using (dependent)
                    {
                        Collect(dependent.ServiceName);
                    }
                }
            }
            catch (InvalidOperationException)
            {
                // Service disappeared mid-enumeration; ignore.
            }
        }

        Collect(serviceName);

        // Stop dependents first (reverse order), then the target service itself.
        List<string> stoppedOrder = [];
        for (int i = tree.Count - 1; i >= 0; i--)
        {
            if (await StopServiceIfRunningAsync(tree[i]))
            {
                stoppedOrder.Add(tree[i]);
            }
        }

        return stoppedOrder;
    }

    private static async Task<bool> StopServiceIfRunningAsync(string name)
    {
        ServiceControllerStatus status;
        try
        {
            using var probe = new ServiceController(name);
            status = probe.Status;
        }
        catch (InvalidOperationException)
        {
            return false;
        }

        if (status == ServiceControllerStatus.Stopped)
        {
            ConsoleUi.Detail($"Service '{name}' is already stopped");
            return false;
        }

        if (status == ServiceControllerStatus.StopPending)
        {
            await ConsoleUi.RunWithSpinnerAsync(
                $"Waiting for service '{name}' to stop",
                () => Task.Run(() =>
                {
                    using var controller = new ServiceController(name);
                    controller.WaitForStatus(ServiceControllerStatus.Stopped, ServiceTimeout);
                }));
            return true;
        }

        // The ServiceController is created on the worker thread and disposed there,
        // so it can never be disposed underneath an in-flight Stop/WaitForStatus call.
        await ConsoleUi.RunWithSpinnerAsync(
            $"Stopping service '{name}'",
            () => Task.Run(() =>
            {
                using var controller = new ServiceController(name);
                controller.Stop();
                controller.WaitForStatus(ServiceControllerStatus.Stopped, ServiceTimeout);
            }));

        return true;
    }

    private static async Task RestartServicesAsync(List<string> stoppedOrder)
    {
        for (int i = stoppedOrder.Count - 1; i >= 0; i--)
        {
            string name = stoppedOrder[i];
            try
            {
                using var service = new ServiceController(name);
                if (service.Status != ServiceControllerStatus.Running)
                {
                    await ConsoleUi.RunWithSpinnerAsync(
                        $"Starting service '{name}'",
                        () => Task.Run(() =>
                        {
                            service.Start();
                            service.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
                        }));
                }
            }
            catch (Exception ex)
            {
                ConsoleUi.Warning($"Failed to restart service '{name}': {ex.Message}");
            }
        }
    }

    private static async Task EnsureServiceRunningAsync(string serviceName)
    {
        try
        {
            using var service = new ServiceController(serviceName);
            if (service.Status == ServiceControllerStatus.Running)
            {
                return;
            }

            await ConsoleUi.RunWithSpinnerAsync(
                $"Starting service '{serviceName}'",
                () => Task.Run(() =>
                {
                    service.Start();
                    service.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
                }));
        }
        catch (Exception ex)
        {
            ConsoleUi.Warning($"Failed to start service '{serviceName}': {ex.Message}");
        }
    }

    private static Task ExecuteAsync(string fileName, IReadOnlyList<string> arguments)
    {
        return ExecuteCoreAsync(fileName, psi =>
        {
            foreach (string arg in arguments)
            {
                psi.ArgumentList.Add(arg);
            }
        });
    }

    private static Task ExecuteRawAsync(string fileName, string rawArguments)
    {
        return ExecuteCoreAsync(fileName, psi => psi.Arguments = rawArguments);
    }

    private static async Task ExecuteCoreAsync(string fileName, Action<ProcessStartInfo> configureArgs)
    {
        using var process = new Process();
        process.StartInfo.FileName = fileName;
        process.StartInfo.RedirectStandardOutput = true;
        process.StartInfo.RedirectStandardError = true;
        process.StartInfo.CreateNoWindow = true;
        process.StartInfo.UseShellExecute = false;
        configureArgs(process.StartInfo);

        if (!process.Start())
        {
            throw new InvalidOperationException($"Failed to start process '{fileName}'.");
        }

        // Read both streams concurrently before awaiting exit to avoid pipe deadlocks.
        Task<string> stdoutTask = process.StandardOutput.ReadToEndAsync();
        Task<string> stderrTask = process.StandardError.ReadToEndAsync();

        await process.WaitForExitAsync();

        string stdout = SanitizeOutput(await stdoutTask);
        string stderr = SanitizeOutput(await stderrTask);

        if (process.ExitCode != 0)
        {
            string details = string.Join(
                Environment.NewLine,
                new[] { stderr, stdout }.Where(static s => !string.IsNullOrWhiteSpace(s)));

            throw new CommandExecutionException(
                $"Command '{fileName}' failed with exit code {process.ExitCode}.",
                details);
        }
    }

    private static string SanitizeOutput(string text)
    {
        // sfc.exe writes UTF-16LE when redirected, leaving embedded NUL characters under single-byte codepages.
        return text.Replace("\0", string.Empty).Trim();
    }

    private static bool IsAdministrator()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    private sealed class CommandExecutionException(string message, string details) : Exception(message)
    {
        public string Details { get; } = details;
    }
}
