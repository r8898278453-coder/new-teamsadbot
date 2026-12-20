using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Handover;

namespace TeamsADBot.Core.Configuration;

public enum ResetServiceState { Disabled,AwaitingAdministrator,Active,Revoked,RecoveryRequired }
public sealed record ResetServiceChallenge(Guid ChallengeId,ResetPilotBinding Binding,long EmergencyFence,
    string AdministratorSid,DateTimeOffset ExpiresUtc);

// Unregistered source candidate. One instance per process. Caller must
// choose a single write mode for the process and independently prove all
// native evidence; do not run alongside an unlock activation state machine.
public sealed class ResetServiceActivation
{
    private readonly object sync=new();
    private readonly Guid instance=Guid.NewGuid();
    private readonly OperationLedger ledger;
    private readonly UnlockActivationMarker marker;
    private readonly TimeProvider clock;
    private readonly Func<ResetPilotPolicy,bool> currentScope;
    private ResetServiceState state=ResetServiceState.Disabled;
    private ResetServiceChallenge? challenge;
    private ResetPilotPolicy? policy;
    private string? receipt;

    // currentScope includes independent current G09, protected approval,
    // browser configuration/key storage, service and owned tunnel proof.
    // It must not acquire this object's lock through another callback.
    public ResetServiceActivation(OperationLedger ledger,UnlockActivationMarker marker,
        TimeProvider clock,Func<ResetPilotPolicy,bool> currentScope)
    {
        this.ledger=ledger;this.marker=marker;this.clock=clock;this.currentScope=currentScope;
        if(!marker.ConfirmStopped())state=ResetServiceState.RecoveryRequired;
    }
    public ResetServiceState State {get{lock(sync)return state;}}
    private bool Scope(ResetPilotPolicy p,ResetPilotBinding b,long fence)=>
        clock.GetUtcNow()>=p.IssuedUtc&&clock.GetUtcNow()<p.ExpiresUtc&&
        currentScope(p)&&ledger.UnlockEmergencyFence()==fence&&ledger.IsCurrentBrowserKeyRingProvisioning(b.KeyRing);
    private static bool AdminSid(string? sid,string serviceSid)=>sid is {Length:>0 and <=184}&&
        sid!=serviceSid&&sid.StartsWith("S-1-5-21-",StringComparison.Ordinal)&&
        sid.Skip(2).All(c=>c=='-'||char.IsAsciiDigit(c));

    // Called only by a trusted local elevated administrator handler.
    // SID comes from the verified peer token, never a submitted DTO.
    public ResetServiceChallenge? TryIssue(ResetPilotPolicy approved,Func<string?> localAdministrator)
    {
        lock(sync)
        {
            if(state!=ResetServiceState.Disabled)return null;
            try
            {
                var binding=approved.BindActivation(instance);
                string? sid=localAdministrator();
                if(!AdminSid(sid,binding.KeyRing.ServiceSid))return null;
                if(!marker.ConfirmStopped()){state=ResetServiceState.RecoveryRequired;return null;}
                long? fence=ledger.UnlockEmergencyFence();
                if(fence is null||!Scope(approved,binding,fence.Value)||
                    localAdministrator()!=sid||!marker.ConfirmStopped())return null;
                var now=clock.GetUtcNow();var deadline=now.AddMinutes(2);
                if(deadline>approved.ExpiresUtc)deadline=approved.ExpiresUtc;
                if(now>=deadline||!Scope(approved,binding,fence.Value)||!marker.ConfirmStopped()||localAdministrator()!=sid)
                    return null;
                challenge=new(Guid.NewGuid(),binding,fence.Value,sid!,deadline);
                policy=approved;state=ResetServiceState.AwaitingAdministrator;return challenge;
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){state=ResetServiceState.Revoked;return null;}
        }
    }
    private bool PendingCurrent()=>challenge is not null&&policy is not null&&
        clock.GetUtcNow()<challenge.ExpiresUtc&&Scope(policy,challenge.Binding,challenge.EmergencyFence);
    private bool ReceiptCurrent(ResetServiceChallenge c,string applied)=>marker.ConfirmReleased()&&
        ledger.IsCurrentResetActivation(c.Binding,c.EmergencyFence,c.AdministratorSid,applied,clock.GetUtcNow());
    public bool Acknowledge(ResetServiceChallenge response,string appliedReceipt,Func<string?> localAdministrator)
    {
        lock(sync)
        {
            if(state!=ResetServiceState.AwaitingAdministrator)return false;
            try
            {
                // An unrelated peer cannot consume the original peer's challenge.
                if(challenge is null||localAdministrator()!=challenge.AdministratorSid)return false;
                if(response!=challenge||!PendingCurrent()||
                    !ReceiptCurrent(challenge,appliedReceipt)||!PendingCurrent()||
                    localAdministrator()!=challenge.AdministratorSid||!marker.ConfirmReleased())
                {state=ResetServiceState.Revoked;return false;}
                receipt=appliedReceipt;state=ResetServiceState.Active;return true;
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){state=ResetServiceState.Revoked;return false;}
        }
    }
    public ResetPilotPolicies? Current()
    {
        lock(sync)
        {
            try
            {
                if(state==ResetServiceState.AwaitingAdministrator)
                {
                    if(!PendingCurrent())state=ResetServiceState.Revoked;
                    return null;
                }
                if(state!=ResetServiceState.Active||policy is null||challenge is null||receipt is null)return null;
                if(!Scope(policy,challenge.Binding,challenge.EmergencyFence)||!ReceiptCurrent(challenge,receipt)||
                    !Scope(policy,challenge.Binding,challenge.EmergencyFence)||!marker.ConfirmReleased())
                {state=ResetServiceState.Revoked;return null;}
                var result=policy.Compose(instance,new(challenge.Binding,true,true,true,true,true,false),clock.GetUtcNow());
                if(result is null)state=ResetServiceState.Revoked;
                return result;
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){state=ResetServiceState.Revoked;return null;}
        }
    }
    // During the handshake a stopped marker or exact released marker can
    // preserve transport only, never public authorization. A missing,
    // corrupt or contended marker fails closed. No permissive fallback to
    // historical PREPARED alone. Native integration must address legitimate
    // exclusive-handle contention without weakening this boundary.
    public bool TransportAllowed()
    {
        lock(sync)
        {
            try
            {
                if(state==ResetServiceState.Disabled)return marker.ConfirmStopped();
                if(state==ResetServiceState.Active)return Current() is not null;
                if(state!=ResetServiceState.AwaitingAdministrator||!PendingCurrent()||challenge is null)
                {if(state==ResetServiceState.AwaitingAdministrator)state=ResetServiceState.Revoked;return false;}
                if(marker.ConfirmStopped())return true;
                if(marker.ConfirmReleased()&&ledger.HasCurrentResetPreparation(challenge.Binding,
                    challenge.EmergencyFence,challenge.AdministratorSid,clock.GetUtcNow())&&PendingCurrent())return true;
                state=ResetServiceState.Revoked;return false;
            }
            catch(Exception ex) when(ex is not OutOfMemoryException){state=ResetServiceState.Revoked;return false;}
        }
    }
    public bool ReadOnlyAllowed(){lock(sync)return state==ResetServiceState.Disabled&&marker.ConfirmStopped();}
    public void ChildLost(){lock(sync)if(state!=ResetServiceState.Disabled)state=ResetServiceState.Revoked;}
    public void Revoke(){lock(sync)state=ResetServiceState.Revoked;}
}
