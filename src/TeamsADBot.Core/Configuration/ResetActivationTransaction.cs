using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Handover;

namespace TeamsADBot.Core.Configuration;

// No IPC or service registration. A successful transaction is only a
// receipt for a subsequent independent service acknowledgement. Shared
// marker primitive never grants reset or unlock by itself.
public sealed record ResetActivationResult(bool ReadyForServiceAcknowledgement,bool PersistedStop,
    string? AppliedReceiptId,string? TerminalReceiptId);

public static class ResetActivationTransaction
{
    // Caller supplies fresh service challenge binding, exact initiating admin,
    // exclusive installation ownership and independently verified current
    // reset/G09/scope evidence. current must not read marker data inside
    // the exclusive marker handle. rollbackOwnership must remain independent
    // of feature approval; it must still prove safe protected ownership.
    public static ResetActivationResult Execute(OperationLedger ledger,ResetPilotBinding binding,
        long emergencyFence,string expectedAdminSid,UnlockActivationMarker marker,
        Func<string?> administrator,Func<bool> current,Func<bool> rollbackOwnership,TimeProvider clock)
    {
        string? prepared=null;
        bool releaseAttempted=false;
        bool Current()=>current()&&rollbackOwnership()&&administrator()==expectedAdminSid&&
            clock.GetUtcNow()>=binding.IssuedUtc&&clock.GetUtcNow()<binding.ExpiresUtc&&
            ledger.UnlockEmergencyFence()==emergencyFence&&ledger.IsCurrentBrowserKeyRingProvisioning(binding.KeyRing);
        // Best effort terminal audit may use independently current rollback
        // ownership and the same elevated actor even after approval revocation.
        // It cannot create an APPLIED receipt or establish write authority.
        string? RollbackAdmin()=>rollbackOwnership()&&administrator()==expectedAdminSid?expectedAdminSid:null;
        try
        {
            if(!Current()||!marker.ConfirmStopped())return new(false,marker.ConfirmStopped(),null,null);
            prepared=ledger.RecordResetActivation(binding,emergencyFence,expectedAdminSid,"PREPARED",
                administrator,Current,marker.ConfirmStopped,clock.GetUtcNow());
            if(!Current()||!marker.ConfirmStopped())throw new InvalidOperationException("RESET_PREPARE_REVOKED");
            releaseAttempted=true;
            marker.Release(Current);
            string applied=ledger.RecordResetActivation(binding,emergencyFence,expectedAdminSid,"APPLIED",
                administrator,Current,marker.ConfirmReleased,clock.GetUtcNow());
            if(!Current()||!marker.ConfirmReleased()||
                !ledger.IsCurrentResetActivation(binding,emergencyFence,expectedAdminSid,applied,clock.GetUtcNow())||
                !Current()||!marker.ConfirmReleased())
                throw new InvalidOperationException("RESET_APPLY_UNCONFIRMED");
            return new(true,false,applied,null);
        }
        catch(Exception ex) when(ex is not OutOfMemoryException)
        {
            // Never adopt or overwrite an unrelated released marker when
            // preparation did not complete. Once our release was attempted,
            // STOP restoration takes priority over feature approval or audit.
            bool stopped=releaseAttempted?marker.RestoreStop(rollbackOwnership):marker.ConfirmStopped();
            string? terminal=null;
            if(prepared is not null)
            {
                try
                {
                    terminal=ledger.RecordResetActivation(binding,emergencyFence,expectedAdminSid,
                        stopped?"BLOCKED":"OUTCOME_UNKNOWN",RollbackAdmin,rollbackOwnership,
                        stopped?marker.ConfirmStopped:()=>true,clock.GetUtcNow());
                }
                catch(Exception failure) when(failure is not OutOfMemoryException){/* no receipt claimed */}
            }
            return new(false,stopped&&marker.ConfirmStopped(),null,terminal);
        }
    }
}
