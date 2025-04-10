#define DEBUG

/*
 *  Multiple RDP Patcher v1.1 - Windows 11 pro x64 24H2
 */

using System.Diagnostics;
using System.Security.Principal;

namespace RdpPatch;

internal static class RdpPatch
{
    /**
     * use from cmd command line with administrator privileges
     */
    private static void Main(string[] args)
    {
        if (!IsAdministrator()) {
            Console.WriteLine("! This program must be run as administrator.");
            return;
        }

        const string systemPath = "C:\\Windows\\System32\\";

        string userDir = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string workingPath = Path.Combine(userDir, ".rdppatch\\");

        Directory.CreateDirectory(workingPath);

        // #if DEBUG
        //         const string systemFile = systemPath + "termsrv-test.dll";
        //         const string workingFile = workingPath + "termsrv-test.dll";
        //         const string backupFile = systemPath + "termsrv-test.dll.bak";
        // #else
        string systemFile = systemPath + "termsrv.dll";
        string workingFile = workingPath + "termsrv.dll";
        string backupFile = systemPath + "termsrv.dll.bak";
        // #endif

        Console.WriteLine("> Restoring original termsrv.dll");

        Execute($"sfc /scanfile=\"{systemFile}\"");
        Console.WriteLine("> Setting permissions");

        Execute("takeown /F " + systemFile + " /A");
        Execute("icacls " + systemFile + " /grant Administrators:F");

        Console.WriteLine("> Creating working copy: {0}", workingFile);

        // remove working file
        if (File.Exists(workingFile)) {
            File.Delete(workingFile);
        }

        // create working file
        File.Copy(systemFile, workingFile);

        Console.WriteLine("> Patching working copy");

        /*
         *  Usare mpth_small.exe per cambiare il valore di:
         * - cercare:          39 81 3C 06 00 00 0F 84 ** ** ** **
         * - sostituire con:   B8 00 01 00 00 89 81 38 06 00 00 90
         *
         *  After 24H2:
         *  - cercare:          8B 81 38 06 00 00 39 81 3C 06 00 00 75
         *  - sostituire con:   B8 00 01 00 00 89 81 38 06 00 00 90 EB
         */

        // byte[] find = { 0x39, 0x81, 0x3C, 0x06, 0x00, 0x00, 0x0F, 0x85 };
        // byte[] replace = { 0xB8, 0x00, 0x01, 0x00, 0x00, 0x89, 0x81, 0x38, 0x06, 0x00, 0x00, 0x90 };
        byte[] find = { 0x8B, 0x81, 0x38, 0x06, 0x00, 0x00, 0x39, 0x81, 0x3C, 0x06, 0x00, 0x00, 0x75 };
        byte[] replace = { 0xB8, 0x00, 0x01, 0x00, 0x00, 0x89, 0x81, 0x38, 0x06, 0x00, 0x00, 0x90, 0xEB };
        byte[] file = File.ReadAllBytes(workingFile);

        int i, j, iMax = file.Length;

        for (i = 0; i <= iMax - find.Length; i++) {
            for (j = 0; j < find.Length; j++) {
                if (file[i + j] != find[j]) {
                    break;
                }
            }

            if (j == find.Length) {
                break;
            }
        }

        if (i > iMax - find.Length) {
            Console.WriteLine("! Patch not applied: pattern not found.");
            return;
        }

        // apply patch
        for (j = 0; j < replace.Length; j++) {
            // Console.WriteLine(" > {0:X2} => {1:X2}", file[i + j], replace[j]);
            file[i + j] = replace[j];
        }

        // update working copy
        File.WriteAllBytes(workingFile, file);

        Console.WriteLine("> Removing backup file: {0}", backupFile);

        // remove backup file
        if (File.Exists(backupFile)) {
            File.Delete(backupFile);
        }

        Console.WriteLine("> Renaming system file: {0} => {1}", systemFile, backupFile);

        // rename system file as backup
        File.Move(systemFile, backupFile);

        Console.WriteLine("> Copy working copy to system file: {0} => {1}", workingFile, systemFile);

        // copy working copy to system file
        File.Copy(workingFile, systemFile);

        Console.WriteLine("> Patch applied successfully.");
    }

    private static void Execute(string command)
    {
        var cmd = new Process();
        cmd.StartInfo.FileName = "cmd.exe";
        cmd.StartInfo.Arguments = "/c " + command;
        cmd.StartInfo.RedirectStandardInput = true;
        cmd.StartInfo.RedirectStandardOutput = true;
        cmd.StartInfo.CreateNoWindow = true;
        cmd.StartInfo.UseShellExecute = false;
        cmd.StartInfo.RedirectStandardError = true;
        cmd.Start();

        ShowSpinnerUntil(cmd).Wait();

        string output = cmd.StandardOutput.ReadToEnd();
        string error = cmd.StandardError.ReadToEnd();
    }

    private static bool IsAdministrator()
    {
        using (WindowsIdentity identity = WindowsIdentity.GetCurrent()) {
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    private static async Task ShowSpinnerUntil(Process process)
    {
        char[] spinner = { '|', '/', '-', '\\' };
        var index = 0;

        while (!process.HasExited) {
            Console.Write(spinner[index]);
            await Task.Delay(100);
            Console.Write('\b');
            index = (index + 1) % spinner.Length;
        }

        Console.Write(" \b");
    }
}