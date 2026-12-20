using System.Globalization;
using System.Text.Json;
using TeamsADBot.Core.Handover;

namespace TeamsADBot.Core.Audit;

public sealed partial class OperationLedger
{
    private static bool ValidResetBinding(ResetPilotBinding? b)=>b is not null&&b.ApprovalId!=Guid.Empty&&
        b.ServiceInstance!=Guid.Empty&&b.Revision>=3&&ActivationHash(b.ApprovalSha256)&&
        ActivationHash(b.RuntimePackageSha256)&&ActivationHash(b.TunnelApprovalSha256)&&
        b.KeyRing is not null&&b.KeyRing.IsValid&&b.ApprovalId!=b.KeyRing.ProvisioningId&&
        b.ApprovalId!=b.KeyRing.G09Reference&&b.IssuedUtc.Offset==TimeSpan.Zero&&
        b.ExpiresUtc.Offset==TimeSpan.Zero&&b.ExpiresUtc>b.IssuedUtc&&
        b.ExpiresUtc-b.IssuedUtc<=TimeSpan.FromHours(1);

    private static string ResetDetails(ResetPilotBinding b,long emergencyFence)=>JsonSerializer.Serialize(new{
        action="RESET_ACTIVATION",revision=b.Revision,approvalDigest=b.ApprovalSha256,
        runtimeDigest=b.RuntimePackageSha256,tunnelDigest=b.TunnelApprovalSha256,
        keyRingDigest=b.KeyRing.Digest(),serviceInstance=b.ServiceInstance.ToString("N"),
        issuedUtc=Utc(b.IssuedUtc),expiresUtc=Utc(b.ExpiresUtc),emergencyFence});

    // Candidate durable receipt only. The server-owned challenge captures the
    // emergency fence before the elevated transaction. Native callers must
    // independently prove exclusive ownership, current G09, service, tunnel,
    // key ring and marker state. No marker writes or public routes here.
    public string RecordResetActivation(ResetPilotBinding b,long emergencyFence,string expectedAdminSid,
        string outcome,Func<string?> administrator,Func<bool> current,Func<bool> markerMatches,DateTimeOffset now)
    {
        if(!ValidResetBinding(b)||emergencyFence<0||SearchSid(expectedAdminSid)!=expectedAdminSid||
            expectedAdminSid==b.KeyRing.ServiceSid||retainedStorageApproved is null||
            outcome is not ("PREPARED" or "APPLIED" or "BLOCKED" or "OUTCOME_UNKNOWN")||
            ((outcome is "PREPARED" or "APPLIED")&&(now<b.IssuedUtc||now>=b.ExpiresUtc)))
            throw new ArgumentException("RESET_ACTIVATION_INVALID");
        bool active=outcome is "PREPARED" or "APPLIED";
        bool Approved()=>current()&&markerMatches()&&(!active||
            (UnlockEmergencyFence()==emergencyFence&&IsCurrentBrowserKeyRingProvisioning(b.KeyRing)));
        string? Admin()=>administrator()==expectedAdminSid?expectedAdminSid:null;
        string sid=BackupAdmin(Admin,Approved());
        RequireOperationalRetainedStorage();
        string key=b.ApprovalId.ToString("N"),id=Guid.NewGuid().ToString("N"),details=ResetDetails(b,emergencyFence);
        using(var db=Open())
        using(var tx=db.BeginTransaction(deferred:false))
        {
            const string prepare="""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$key,$now,$local,'MANAGER_CHANGE',$sid,$outcome,$details,$version
WHERE NOT EXISTS(SELECT 1 FROM audit_events WHERE event_type='MANAGER_CHANGE' AND correlation_id=$key)
AND NOT EXISTS(SELECT 1 FROM audit_events WHERE event_type='MANAGER_CHANGE'
 AND json_extract(details_json,'$.action') IN ('RESET_ACTIVATION','UNLOCK_ACTIVATION')
 AND (json_extract(details_json,'$.revision') >= $revision OR json_extract(details_json,'$.approvalDigest')=$digest))
AND (SELECT coalesce(max(event_id),0) FROM audit_events WHERE event_type='EMERGENCY_DISABLE')=$fence;
""";
            const string apply="""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$key,$now,$local,'MANAGER_CHANGE',$sid,$outcome,$details,$version
FROM audit_events p JOIN audit_export_outbox o ON o.event_guid=p.event_guid
WHERE p.correlation_id=$key AND p.event_type='MANAGER_CHANGE' AND p.outcome='PREPARED'
 AND p.details_json=$details AND p.actor_windows_sid=$sid AND p.timestamp_utc<=$now
AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.event_id>p.event_id AND
 (n.event_type='EMERGENCY_DISABLE' OR (n.event_type='MANAGER_CHANGE' AND json_extract(n.details_json,'$.action')
 IN ('RESET_ACTIVATION','UNLOCK_ACTIVATION','READ_ONLY_CONFIG','BROWSER_KEY_RING','REPAIR','UNINSTALL','IPC_ACL','STOP','RESTART'))))
AND (SELECT coalesce(max(event_id),0) FROM audit_events WHERE event_type='EMERGENCY_DISABLE')=$fence;
""";
            const string terminate="""
INSERT INTO audit_events(event_guid,correlation_id,timestamp_utc,timestamp_local,event_type,actor_windows_sid,outcome,details_json,app_version)
SELECT $id,$key,$now,$local,'MANAGER_CHANGE',$sid,$outcome,$details,$version
FROM audit_events p JOIN audit_export_outbox o ON o.event_guid=p.event_guid
WHERE p.correlation_id=$key AND p.event_type='MANAGER_CHANGE' AND p.outcome='PREPARED'
 AND p.details_json=$details AND p.actor_windows_sid=$sid AND p.timestamp_utc<=$now
AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.correlation_id=$key AND n.event_type='MANAGER_CHANGE'
 AND n.outcome IN ('BLOCKED','OUTCOME_UNKNOWN'));
""";
            if(active&&(Count(db,tx,"SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL AND last_error_code IS NOT NULL;")>0||
                Count(db,tx,"SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL;")>=10000))
                throw new InvalidOperationException("RESET_ACTIVATION_AUDIT_UNHEALTHY");
            using(var cmd=Command(db,tx,outcome=="PREPARED"?prepare:outcome=="APPLIED"?apply:terminate,
                ("$id",id),("$key",key),("$now",Utc(now)),("$local",now.ToOffset(TimeSpan.FromMinutes(330)).ToString("O",CultureInfo.InvariantCulture)),
                ("$sid",sid),("$outcome",outcome),("$details",details),("$version",Version),
                ("$revision",b.Revision),("$digest",b.ApprovalSha256),("$fence",emergencyFence)))
                if(cmd.ExecuteNonQuery()!=1)throw new InvalidOperationException("RESET_ACTIVATION_SEQUENCE");
            using(var outbox=Command(db,tx,"INSERT INTO audit_export_outbox(event_guid,created_utc) VALUES($id,$now);",("$id",id),("$now",Utc(now))))
                if(outbox.ExecuteNonQuery()!=1)throw new InvalidOperationException("RESET_ACTIVATION_OUTBOX");
            RecheckBackup(Admin,Approved,sid);RequireOperationalRetainedStorage();tx.Commit();
        }
        RequireOperationalRetainedStorage();RecheckBackup(Admin,Approved,sid);return id;
    }

    // Exact receipt ID and issuing administrator are mandatory. No optional
    // receipt lookup for service acknowledgement. No fallback to unlock.
    // Independent live scope and marker checks still required on every use.
    public bool IsCurrentResetActivation(ResetPilotBinding b,long emergencyFence,string expectedAdminSid,
        string appliedReceiptId,DateTimeOffset now)
    {
        if(!ValidResetBinding(b)||emergencyFence<0||SearchSid(expectedAdminSid)!=expectedAdminSid||
            expectedAdminSid==b.KeyRing.ServiceSid||retainedStorageApproved is null||
            now<b.IssuedUtc||now>=b.ExpiresUtc||!Guid.TryParseExact(appliedReceiptId,"N",out var receipt)||receipt==Guid.Empty)
            return false;
        try
        {
            if(!IsCurrentBrowserKeyRingProvisioning(b.KeyRing))return false;
            using var db=Open();using var tx=db.BeginTransaction(deferred:true);
            bool matched=Count(db,tx,"""
SELECT count(*) FROM audit_events p
JOIN audit_events a ON a.correlation_id=p.correlation_id
JOIN audit_export_outbox po ON po.event_guid=p.event_guid
JOIN audit_export_outbox ao ON ao.event_guid=a.event_guid
WHERE p.correlation_id=$key AND p.event_type='MANAGER_CHANGE' AND p.outcome='PREPARED'
 AND p.details_json=$details AND p.actor_windows_sid=$sid
AND a.event_type=p.event_type AND a.outcome='APPLIED' AND a.details_json=p.details_json
 AND a.actor_windows_sid=$sid AND a.event_guid=$receipt AND a.event_id>p.event_id AND a.timestamp_utc>=p.timestamp_utc
 AND a.timestamp_utc<=$now
AND (SELECT count(*) FROM audit_events x WHERE x.correlation_id=$key AND x.event_type='MANAGER_CHANGE')=2
AND (SELECT coalesce(max(event_id),0) FROM audit_events WHERE event_type='EMERGENCY_DISABLE')=$fence
AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.event_id>p.event_id AND n.event_id<>a.event_id AND
 (n.event_type='EMERGENCY_DISABLE' OR (n.event_type='MANAGER_CHANGE' AND json_extract(n.details_json,'$.action')
 IN ('RESET_ACTIVATION','UNLOCK_ACTIVATION','READ_ONLY_CONFIG','BROWSER_KEY_RING','REPAIR','UNINSTALL','IPC_ACL','STOP','RESTART'))))
AND NOT EXISTS(SELECT 1 FROM audit_export_outbox WHERE exported_utc IS NULL AND last_error_code IS NOT NULL)
AND (SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL)<10000;
""",("$key",b.ApprovalId.ToString("N")),("$details",ResetDetails(b,emergencyFence)),
                ("$sid",expectedAdminSid),("$receipt",appliedReceiptId),("$fence",emergencyFence),("$now",Utc(now)))==1;
            RequireOperationalRetainedStorage();return matched;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
    // Transport continuity only. Exact pending receipt or applied pair;
    // never a substitute for acknowledgement or dispatch authority.
    public bool HasCurrentResetPreparation(ResetPilotBinding b,long emergencyFence,string expectedAdminSid,DateTimeOffset now)
    {
        if(!ValidResetBinding(b)||emergencyFence<0||SearchSid(expectedAdminSid)!=expectedAdminSid||
            expectedAdminSid==b.KeyRing.ServiceSid||retainedStorageApproved is null||
            now<b.IssuedUtc||now>=b.ExpiresUtc)return false;
        try
        {
            if(!IsCurrentBrowserKeyRingProvisioning(b.KeyRing))return false;
            using var db=Open();using var tx=db.BeginTransaction(deferred:true);
            bool matched=Count(db,tx,"""
SELECT count(*) FROM audit_events p JOIN audit_export_outbox po ON po.event_guid=p.event_guid
WHERE p.correlation_id=$key AND p.event_type='MANAGER_CHANGE' AND p.outcome='PREPARED'
AND p.details_json=$details AND p.actor_windows_sid=$sid AND p.timestamp_utc<=$now
AND (SELECT coalesce(max(event_id),0) FROM audit_events WHERE event_type='EMERGENCY_DISABLE')=$fence
AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.event_id>p.event_id AND
 (n.event_type='EMERGENCY_DISABLE' OR (n.event_type='MANAGER_CHANGE' AND json_extract(n.details_json,'$.action')
 IN ('RESET_ACTIVATION','UNLOCK_ACTIVATION','READ_ONLY_CONFIG','BROWSER_KEY_RING','REPAIR','UNINSTALL','IPC_ACL','STOP','RESTART')))
 AND NOT (n.event_type='MANAGER_CHANGE' AND n.correlation_id=p.correlation_id AND n.outcome='APPLIED'
 AND n.details_json=p.details_json AND n.actor_windows_sid=p.actor_windows_sid AND n.timestamp_utc>=$nowStart AND n.timestamp_utc<=$now
 AND EXISTS(SELECT 1 FROM audit_export_outbox ao WHERE ao.event_guid=n.event_guid)))
AND (SELECT count(*) FROM audit_events x WHERE x.correlation_id=$key AND x.event_type='MANAGER_CHANGE') IN (1,2)
AND NOT EXISTS(SELECT 1 FROM audit_export_outbox WHERE exported_utc IS NULL AND last_error_code IS NOT NULL)
AND (SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL)<10000;
""",("$key",b.ApprovalId.ToString("N")),("$details",ResetDetails(b,emergencyFence)),
                ("$sid",expectedAdminSid),("$fence",emergencyFence),("$now",Utc(now)),("$nowStart",Utc(b.IssuedUtc)))==1;
            RequireOperationalRetainedStorage();return matched;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }

}
