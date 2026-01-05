using System;
using System.Management;

class DnsZoneCreator
{
    static void Main()
    {
        // Connect to WMI DNS namespace
        ManagementScope scope = new ManagementScope(@"\\.\root\MicrosoftDNS");
        scope.Connect();

        // Create zone
        ManagementClass zoneClass = new ManagementClass(scope, new ManagementPath("MicrosoftDNS_Zone"), null);
        ManagementBaseObject inParams = zoneClass.GetMethodParameters("CreateZone");
        
        inParams["ZoneName"] = "atp.azure.com";
        inParams["ZoneType"] = 0;  // Primary
        inParams["DsIntegrated"] = false;  // File-backed, no replication
        inParams["DataFileName"] = "atp.azure.com.dns";
        
        ManagementBaseObject outParams = zoneClass.InvokeMethod("CreateZone", inParams, null);

        // Add A record
        ManagementClass recordClass = new ManagementClass(scope, new ManagementPath("MicrosoftDNS_AType"), null);
        ManagementBaseObject recordParams = recordClass.GetMethodParameters("CreateInstanceFromPropertyData");
        
        recordParams["DnsServerName"] = Environment.MachineName;
        recordParams["ContainerName"] = "atp.azure.com";
        recordParams["OwnerName"] = "*.atp.azure.com";
        recordParams["RecordClass"] = 1;
        recordParams["TTL"] = 3600;
        recordParams["RecordData"] = "127.0.0.1";
        
        recordClass.InvokeMethod("CreateInstanceFromPropertyData", recordParams, null);
        
        Console.WriteLine("Zone created successfully");
    }
}