# Windows Hello / passkey assertion through the Windows WebAuthn API (webauthn.dll).
# Requires Windows 10 build 1903 or later. No extra installation is needed.

$script:Source = @'
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace CyberArkAwsCli
{
    public class AssertionResult
    {
        public byte[] CredentialId;
        public byte[] AuthenticatorData;
        public byte[] Signature;
        public byte[] UserHandle;
    }

    public static class WindowsHello
    {
        [StructLayout(LayoutKind.Sequential)]
        private struct ClientData
        {
            public int Version;
            public int JsonLength;
            public IntPtr Json;
            public IntPtr HashAlgId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Credential
        {
            public int Version;
            public int IdLength;
            public IntPtr Id;
            public IntPtr CredentialType;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct GetAssertionOptions
        {
            public int Version;
            public int TimeoutMilliseconds;
            public int CredentialCount;
            public IntPtr Credentials;
            public int ExtensionCount;
            public IntPtr Extensions;
            public int AuthenticatorAttachment;
            public int UserVerificationRequirement;
            public int Flags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct Assertion
        {
            public int Version;
            public int AuthenticatorDataLength;
            public IntPtr AuthenticatorData;
            public int SignatureLength;
            public IntPtr Signature;
            public Credential Credential;
            public int UserIdLength;
            public IntPtr UserId;
        }

        [DllImport("webauthn.dll")]
        private static extern int WebAuthNGetApiVersionNumber();

        [DllImport("webauthn.dll", CharSet = CharSet.Unicode)]
        private static extern int WebAuthNAuthenticatorGetAssertion(IntPtr window, string rpId,
            ref ClientData clientData, ref GetAssertionOptions options, out IntPtr assertion);

        [DllImport("webauthn.dll")]
        private static extern void WebAuthNFreeAssertion(IntPtr assertion);

        [DllImport("webauthn.dll")]
        private static extern IntPtr WebAuthNGetErrorName(int result);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        public static bool IsAvailable()
        {
            try { return WebAuthNGetApiVersionNumber() >= 1; }
            catch (DllNotFoundException) { return false; }
            catch (EntryPointNotFoundException) { return false; }
        }

        private static IntPtr Allocate(int size, List<IntPtr> allocations)
        {
            IntPtr pointer = Marshal.AllocHGlobal(size);
            allocations.Add(pointer);
            return pointer;
        }

        private static IntPtr Copy(byte[] data, List<IntPtr> allocations)
        {
            IntPtr pointer = Allocate(data.Length, allocations);
            Marshal.Copy(data, 0, pointer, data.Length);
            return pointer;
        }

        private static IntPtr Text(string value, List<IntPtr> allocations)
        {
            IntPtr pointer = Marshal.StringToHGlobalUni(value);
            allocations.Add(pointer);
            return pointer;
        }

        private static byte[] Read(IntPtr pointer, int length)
        {
            if (pointer == IntPtr.Zero || length <= 0) return null;
            byte[] data = new byte[length];
            Marshal.Copy(pointer, data, 0, length);
            return data;
        }

        // userVerification: 1 = required, 2 = preferred, 3 = discouraged
        public static AssertionResult GetAssertion(string rpId, byte[] clientDataJson, byte[][] allowedIds,
            int userVerification, int timeoutMilliseconds)
        {
            List<IntPtr> allocations = new List<IntPtr>();
            IntPtr assertionPointer = IntPtr.Zero;
            try
            {
                ClientData clientData = new ClientData();
                clientData.Version = 1;
                clientData.JsonLength = clientDataJson.Length;
                clientData.Json = Copy(clientDataJson, allocations);
                clientData.HashAlgId = Text("SHA-256", allocations);

                GetAssertionOptions options = new GetAssertionOptions();
                options.Version = 1;
                options.TimeoutMilliseconds = timeoutMilliseconds;
                options.UserVerificationRequirement = userVerification;

                if (allowedIds != null && allowedIds.Length > 0)
                {
                    int size = Marshal.SizeOf(typeof(Credential));
                    IntPtr list = Allocate(size * allowedIds.Length, allocations);
                    for (int i = 0; i < allowedIds.Length; i++)
                    {
                        Credential credential = new Credential();
                        credential.Version = 1;
                        credential.IdLength = allowedIds[i].Length;
                        credential.Id = Copy(allowedIds[i], allocations);
                        credential.CredentialType = Text("public-key", allocations);
                        Marshal.StructureToPtr(credential, IntPtr.Add(list, i * size), false);
                    }
                    options.CredentialCount = allowedIds.Length;
                    options.Credentials = list;
                }

                int result = WebAuthNAuthenticatorGetAssertion(GetForegroundWindow(), rpId,
                    ref clientData, ref options, out assertionPointer);
                if (result != 0)
                {
                    throw new InvalidOperationException(
                        Marshal.PtrToStringUni(WebAuthNGetErrorName(result)) + " (0x" + result.ToString("X8") + ")");
                }

                Assertion assertion = (Assertion)Marshal.PtrToStructure(assertionPointer, typeof(Assertion));
                AssertionResult output = new AssertionResult();
                output.CredentialId = Read(assertion.Credential.Id, assertion.Credential.IdLength);
                output.AuthenticatorData = Read(assertion.AuthenticatorData, assertion.AuthenticatorDataLength);
                output.Signature = Read(assertion.Signature, assertion.SignatureLength);
                output.UserHandle = Read(assertion.UserId, assertion.UserIdLength);
                return output;
            }
            finally
            {
                if (assertionPointer != IntPtr.Zero) WebAuthNFreeAssertion(assertionPointer);
                foreach (IntPtr pointer in allocations) Marshal.FreeHGlobal(pointer);
            }
        }
    }
}
'@

function Test-WindowsHelloAvailable {
    if (-not ('CyberArkAwsCli.WindowsHello' -as [type])) {
        Add-Type -TypeDefinition $script:Source -Language CSharp
    }
    return [CyberArkAwsCli.WindowsHello]::IsAvailable()
}

# Shows the Windows Hello / passkey prompt and returns the signed assertion.
function Get-WindowsHelloAssertion {
    param(
        [string]$RpId,
        [byte[]]$ClientDataJson,
        [byte[][]]$AllowedIds,
        [int]$UserVerification,
        [int]$Timeout
    )
    return [CyberArkAwsCli.WindowsHello]::GetAssertion($RpId, $ClientDataJson, $AllowedIds, $UserVerification, $Timeout)
}

Export-ModuleMember -Function Test-WindowsHelloAvailable, Get-WindowsHelloAssertion
