using System.IO;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Handover;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.App.Setup;

// Candidate read-only protected adapter. No approval creation, service
// registration or activation. Native caller must independently derive the
// current runtime/tunnel and G09 key-ring scope from protected evidence.
[SupportedOSPlatform("windows")]
internal static class WindowsResetApprovalReader
{
    private static byte[] Read(ServiceRegistrationPlan plan,Func<bool> current)
    {
        var paths=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
        string path=Path.Combine(plan.Layout.DataRoot,ResetPilotPolicy.FileName);
        bool Approved()=>current()&&paths.IsApproved(plan.Layout.DataRoot,true)&&paths.IsApproved(path,false)&&
            WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
        if(!Approved())throw new UnauthorizedAccessException("RESET_APPROVAL_PATH");
        using var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read);
        if(file.Length is <1 or >ResetPilotPolicy.MaxBytes)throw new InvalidDataException("RESET_APPROVAL_SIZE");
        byte[] bytes=new byte[(int)file.Length];
        try
        {
            file.ReadExactly(bytes);
            if(file.ReadByte()!=-1||!Approved())throw new UnauthorizedAccessException("RESET_APPROVAL_PATH");
            return bytes;
        }
        catch{CryptographicOperations.ZeroMemory(bytes);throw;}
    }
    internal static ResetPilotPolicy? TryRead(ServiceRegistrationPlan plan,ReadOnlyMemory<byte> config,
        ReadOnlyPilotPolicy baseline,ResetPilotScope scope,Func<bool> current)
    {
        byte[]? bytes=null;
        try
        {
            var role=WindowsLocalRoleApproval.Read(plan);
            if(role is null||scope.Runtime.InstallationId!=role.InstallationReference||scope.Runtime.Host!=Environment.MachineName||
                scope.Runtime.ServiceSid!=plan.AccountSid||scope.Runtime.ArtifactSha256!=plan.ExecutableSha256.ToUpperInvariant())return null;
            bool Approved()=>current()&&role.SameAs(WindowsLocalRoleApproval.Read(plan));
            bytes=Read(plan,Approved);
            var policy=ResetPilotPolicy.Parse(bytes,config,baseline,scope,DateTimeOffset.UtcNow);
            return Approved()&&IsCurrent(plan,policy,Approved)?policy:null;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return null;}
        finally{if(bytes is not null)CryptographicOperations.ZeroMemory(bytes);}
    }
    // current must independently re-establish the same protected runtime,
    // role, tunnel and G09 evidence. It must not open the marker for data
    // reads while the administrator owns an exclusive transition handle.
    internal static bool IsCurrent(ServiceRegistrationPlan plan,ResetPilotPolicy policy,Func<bool> current)
    {
        byte[]? bytes=null;
        try
        {
            var now=DateTimeOffset.UtcNow;
            if(now<policy.IssuedUtc||now>=policy.ExpiresUtc)return false;
            bytes=Read(plan,current);
            return ReadOnlyRuntimeRevision.Digest(bytes)==policy.ApprovalSha256&&
                DateTimeOffset.UtcNow<policy.ExpiresUtc&&current();
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
        finally{if(bytes is not null)CryptographicOperations.ZeroMemory(bytes);}
    }
}
