// NrptCleaner.cs
// Compile: csc.exe /target:library /platform:x64 /out:NrptCleaner.dll NrptCleaner.cs
// Execute: InstallUtil.exe /logfile= /LogToConsole=false /U NrptCleaner.dll

using System;
using System.Configuration.Install;
using System.Diagnostics;
using Microsoft.Win32;

[System.ComponentModel.RunInstaller(true)]
public class NrptCleaner : Installer
{
    public override void Uninstall(System.Collections.IDictionary savedState)
    {
        try
        {
            CleanNrptRules();
            RefreshDnsClient();
        }
        catch { }
    }

    private void CleanNrptRules()
    {
        string nrptBasePath = @"SYSTEM\CurrentControlSet\Services\DnsCache\Parameters\DnsPolicyConfig";

        using (RegistryKey nrptKey = Registry.LocalMachine.OpenSubKey(nrptBasePath, true))
        {
            if (nrptKey != null)
            {
                // Get all subkey names (GUID rules)
                string[] subKeys = nrptKey.GetSubKeyNames();
                
                foreach (string subKey in subKeys)
                {
                    try
                    {
                        nrptKey.DeleteSubKeyTree(subKey);
                    }
                    catch { }
                }
            }
        }
    }

    private void RefreshDnsClient()
    {
        try
        {
            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = "sc.exe";
            psi.Arguments = "control DnsCache paramchange";
            psi.CreateNoWindow = true;
            psi.UseShellExecute = false;
            psi.WindowStyle = ProcessWindowStyle.Hidden;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;

            Process.Start(psi);
        }
        catch { }
    }
}