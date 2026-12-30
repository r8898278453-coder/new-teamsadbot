using System.Runtime.Versioning;
using TeamsADBot.App.Setup;
using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Handover;
using TeamsADBot.Core.Management;
using TeamsADBot.Core.Teams;

namespace TeamsADBot.App.Hosting;

// Unregistered composition candidate. Construct only in a process selected
// exclusively for reset, never alongside WindowsUnlockServiceActivation.
// All native scope and browser proof callbacks must be independent of the
// reset approval and must not call back into the activation gate.
[SupportedOSPlatform("windows")]
internal sealed class WindowsResetServiceActivation
{
    private readonly ResetServiceActivation gate;
    internal WindowsResetServiceActivation(ServiceRegistrationPlan plan,OperationLedger ledger,
        Func<UnlockPilotScope?> runtimeScope,Uri origin,Func<bool> serviceAndTunnelCurrent,
        Func<bool> browserAuthenticationCurrent)
    {
        WindowsServiceWriteMode.Claim(ServiceWriteMode.Reset);
        var paths=new WindowsConfigPathVerifier(plan.Layout.DataRoot,plan.AccountSid);
        var marker=new UnlockActivationMarker(plan.Layout.DataRoot,new ExactPaths(paths,plan));
        bool Current(ResetPilotPolicy policy)
        {
            if(!serviceAndTunnelCurrent()||!browserAuthenticationCurrent()||runtimeScope() is not {} scope)return false;
            var binding=policy.BindActivation(Guid.Empty);
            if(binding.RuntimePackageSha256!=scope.RuntimePackageSha256||
                binding.TunnelApprovalSha256!=scope.TunnelApprovalSha256)return false;
            bool Runtime()=>serviceAndTunnelCurrent()&&browserAuthenticationCurrent()&&runtimeScope()==scope;
            bool G09()
            {
                var evidence=WindowsG09EvidenceReader.TryRead(plan,scope,origin,Runtime);
                return evidence is not null&&evidence.Binding==binding.KeyRing&&Runtime();
            }
            return G09()&&WindowsResetApprovalReader.IsCurrent(plan,policy,G09)&&
                WindowsBrowserKeyRing.ServiceCurrent(plan,binding.KeyRing,G09)&&G09();
        }
        gate=new(ledger,marker,TimeProvider.System,Current);
    }
    internal LocalResetManagerCommands CreateCommands(Func<ResetPilotPolicy?> readApprovedPolicy)=>new(
        admin=>{var p=admin() is not null?readApprovedPolicy():null;return p is null?null:gate.TryIssue(p,admin);},
        (challenge,receipt,admin)=>gate.Acknowledge(challenge,receipt,admin),gate.Revoke);
    internal ResetServiceState State=>gate.State;
    internal ResetPilotPolicies? Current()=>gate.Current();
    internal bool TransportAllowed()=>gate.TransportAllowed();
    internal bool ReadOnlyAllowed()=>gate.ReadOnlyAllowed();
    internal void ChildLost()=>gate.ChildLost();
    internal void Stop()=>gate.Revoke();
    private sealed class ExactPaths(WindowsConfigPathVerifier paths,ServiceRegistrationPlan plan):IProtectedPathVerifier
    {
        public bool IsApproved(string path,bool directory)=>directory?
            path==plan.Layout.DataRoot&&paths.IsApproved(path,true):
            path==plan.Layout.EmergencyMarker&&paths.IsApproved(path,false)&&
            WindowsLocalRoleRecordStore.ExactFileAcl(path,plan.AccountSid);
    }
}
