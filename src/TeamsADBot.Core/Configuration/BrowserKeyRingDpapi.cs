using System.Runtime.Versioning;
using System.Security.Cryptography;

namespace TeamsADBot.Core.Configuration;

// Non-secret, in-memory current-user DPAPI compatibility observation.
// No key ring files, passwords, credentials or persisted evidence created.
// The trusted caller must independently prove the actual SCM service token.
[SupportedOSPlatform("windows")]
public static class BrowserKeyRingDpapi
{
    public static bool Probe(Func<bool> current)
    {
        byte[]? plain=null,wrapped=null,restored=null;
        try
        {
            if(!current())return false;
            plain=RandomNumberGenerator.GetBytes(32);
            wrapped=ProtectedData.Protect(plain,null,DataProtectionScope.CurrentUser);
            if(!current())return false;
            restored=ProtectedData.Unprotect(wrapped,null,DataProtectionScope.CurrentUser);
            return CryptographicOperations.FixedTimeEquals(plain,restored)&&current();
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        finally
        {
            if(plain is not null)CryptographicOperations.ZeroMemory(plain);
            if(wrapped is not null)CryptographicOperations.ZeroMemory(wrapped);
            if(restored is not null)CryptographicOperations.ZeroMemory(restored);
        }
    }
}
