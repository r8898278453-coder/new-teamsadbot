using System.Security.Cryptography;
using System.Text.Json;

namespace TeamsADBot.Core.Audit;

// An independently reviewed provisioning record, not a reset activation.
// Digest binds the exact dedicated identity, installation, executable and
// G09 evidence. Changing any field requires new explicit reconciliation.
public sealed record BrowserKeyRingBinding(Guid ProvisioningId,Guid InstallationId,string ServiceSid,
    string ArtifactSha256,Guid G09Reference,string ApprovalSha256)
{
    private static bool Hash(string? s)=>s is {Length:64}&&s.All(c=>c is >= '0' and <= '9' or >= 'A' and <= 'F');
    public bool IsValid=>ProvisioningId!=Guid.Empty&&InstallationId!=Guid.Empty&&G09Reference!=Guid.Empty&&
        ProvisioningId!=G09Reference&&Hash(ArtifactSha256)&&Hash(ApprovalSha256)&&
        ServiceSid is {Length:>0 and <=184}&&ServiceSid.StartsWith("S-1-5-21-",StringComparison.Ordinal);
    internal string Digest()=>Convert.ToHexString(SHA256.HashData(JsonSerializer.SerializeToUtf8Bytes(
        new{version=1,scope="BROWSER_KEY_RING",ProvisioningId,InstallationId,ServiceSid,ArtifactSha256,G09Reference,ApprovalSha256})));
}

public sealed partial class OperationLedger
{
    public string RecordBrowserKeyRingProvisioning(BrowserKeyRingBinding binding,string outcome,
        Func<string?> administrator,Func<bool> current,DateTimeOffset now)
    {
        if(binding is null||!binding.IsValid||SearchSid(binding.ServiceSid)!=binding.ServiceSid||
            retainedStorageApproved is null||!current())throw new UnauthorizedAccessException("BROWSER_KEY_RING_AUDIT_DENIED");
        RequireOperationalRetainedStorage();
        string receipt=RecordManagerChange(binding.ProvisioningId,"BROWSER_KEY_RING",outcome,binding.ApprovalSha256,
            binding.Digest(),administrator,current,now);
        RequireOperationalRetainedStorage();
        return receipt;
    }

    // Exact completed provisioning pair with intact outbox, no later
    // provisioning or lifecycle change. Legacy unbound records do not qualify.
    // A current external approval and actual protected filesystem are separate.
    public bool IsCurrentBrowserKeyRingProvisioning(BrowserKeyRingBinding binding)
    {
        if(binding is null||!binding.IsValid||SearchSid(binding.ServiceSid)!=binding.ServiceSid||
            retainedStorageApproved is null)return false;
        try
        {
            using var db=Open();using var tx=db.BeginTransaction(deferred:true);
            bool matched=Count(db,tx,"""
SELECT count(*) FROM audit_events p
JOIN audit_events a ON a.correlation_id=p.correlation_id
JOIN audit_export_outbox po ON po.event_guid=p.event_guid
JOIN audit_export_outbox ao ON ao.event_guid=a.event_guid
WHERE p.correlation_id=$key AND p.event_type='MANAGER_CHANGE' AND p.outcome='PREPARED'
AND json_extract(p.details_json,'$.action')='BROWSER_KEY_RING'
AND json_extract(p.details_json,'$.oldDigest')=$approval
AND json_extract(p.details_json,'$.newDigest')=$digest
AND p.actor_windows_sid<>$service
AND a.event_type=p.event_type AND a.outcome='APPLIED'
AND a.actor_windows_sid=p.actor_windows_sid AND a.details_json=p.details_json
AND a.event_id>p.event_id AND a.timestamp_utc>=p.timestamp_utc
AND (SELECT count(*) FROM audit_events n WHERE n.correlation_id=$key AND n.event_type=p.event_type)=2
AND NOT EXISTS(SELECT 1 FROM audit_events n WHERE n.event_type='MANAGER_CHANGE' AND n.event_id>a.event_id
 AND json_extract(n.details_json,'$.action') IN ('BROWSER_KEY_RING','REPAIR','UNINSTALL'))
AND NOT EXISTS(SELECT 1 FROM audit_export_outbox WHERE exported_utc IS NULL AND last_error_code IS NOT NULL)
AND (SELECT count(*) FROM audit_export_outbox WHERE exported_utc IS NULL)<10000;
""",("$key",binding.ProvisioningId.ToString("N")),("$approval",binding.ApprovalSha256),
                ("$digest",binding.Digest()),("$service",binding.ServiceSid))==1;
            RequireOperationalRetainedStorage();return matched;
        }
        catch(Exception ex) when(ex is not OutOfMemoryException){return false;}
    }
}
