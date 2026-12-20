using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Handover;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.App.Setup;

[SupportedOSPlatform("windows")]
internal static class WindowsG09EvidenceReader
{
    // Caller independently establishes current runtime/tunnel and local role.
    // This reader never provisions keys or enables browser routes.
    internal static G09Evidence? TryRead(ServiceRegistrationPlan plan,UnlockPilotScope scope,Uri origin,Func<bool> current)
    {
        byte[]? bytes=null;
        try
        {
            var role=WindowsLocalRoleApproval.Read(plan);
            if(role is null||scope.InstallationId!=role.InstallationReference||scope.Host!=Environment.MachineName||
                scope.ServiceSid!=plan.AccountSid||scope.ArtifactSha256!=plan.ExecutableSha256.ToUpperInvariant())return null;
            var paths=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
            var path=Path.Combine(plan.Layout.DataRoot,G09Evidence.FileName);
            bool Approved()=>current()&&role.SameAs(WindowsLocalRoleApproval.Read(plan))&&
                paths.IsApproved(plan.Layout.DataRoot,true)&&paths.IsApproved(path,false)&&
                WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
            if(!Approved())return null;
            using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
            if(file.Length is <1 or >G09Evidence.MaxBytes)return null;
            bytes=new byte[(int)file.Length];file.ReadExactly(bytes);
            if(file.ReadByte()!=-1||!Approved())return null;
            var evidence=G09Evidence.Parse(bytes,scope,origin,DateTimeOffset.UtcNow);
            return Approved()&&DateTimeOffset.UtcNow<evidence.ExpiresUtc?evidence:null;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return null;}
        finally{if(bytes is not null)CryptographicOperations.ZeroMemory(bytes);}
    }
}
