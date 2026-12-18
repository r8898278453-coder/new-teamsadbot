using TeamsADBot.Core.Audit;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class BrowserKeyRingAuditTests:IDisposable
{
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-keyring-proof-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private const string Sid="S-1-5-21-1-2-3-1001",Admin="S-1-5-21-1-2-3-1002";
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private readonly BrowserKeyRingBinding binding=new(Guid.NewGuid(),Guid.NewGuid(),Sid,new string('A',64),Guid.NewGuid(),new string('B',64));
    private bool storage=true;
    private OperationLedger Ledger()=>OperationLedger.ForRetainedStorage(Db,()=>storage);
    public BrowserKeyRingAuditTests()
    {
        System.IO.Directory.CreateDirectory(folder);
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var l=new OperationLedger(Db);l.InitializeFreshEmpty();l.PrepareFreshRetainedSidecars();
    }
    private void Record(OperationLedger l,BrowserKeyRingBinding b,string outcome)=>
        l.RecordBrowserKeyRingProvisioning(b,outcome,()=>Admin,()=>true,Now);
    private void Apply(OperationLedger l)
    {Record(l,binding,"PREPARED");Record(l,binding,"APPLIED");}

    [Fact]
    public void ExactCompletedReceiptRequiredAcrossLedgerInstances()
    {
        var l=Ledger();Assert.False(l.IsCurrentBrowserKeyRingProvisioning(binding));
        Record(l,binding,"PREPARED");Assert.False(l.IsCurrentBrowserKeyRingProvisioning(binding));
        Record(l,binding,"APPLIED");Assert.True(Ledger().IsCurrentBrowserKeyRingProvisioning(binding));
    }
    [Theory]
    [InlineData("installation")]
    [InlineData("service")]
    [InlineData("artifact")]
    [InlineData("G09")]
    [InlineData("approval")]
    [InlineData("provisioning")]
    public void ChangedScopeNeverMatches(string field)
    {
        var l=Ledger();Apply(l);
        var changed=field switch
        {
            "installation"=>binding with{InstallationId=Guid.NewGuid()},
            "service"=>binding with{ServiceSid="S-1-5-21-1-2-3-1003"},
            "artifact"=>binding with{ArtifactSha256=new string('C',64)},
            "G09"=>binding with{G09Reference=Guid.NewGuid()},
            "approval"=>binding with{ApprovalSha256=new string('D',64)},
            _=>binding with{ProvisioningId=Guid.NewGuid()}
        };
        Assert.False(l.IsCurrentBrowserKeyRingProvisioning(changed));
    }
    [Fact]
    public void PendingReplacementInvalidatesEarlierProof()
    {
        var l=Ledger();Apply(l);
        var next=binding with{ProvisioningId=Guid.NewGuid()};Record(l,next,"PREPARED");
        Assert.False(l.IsCurrentBrowserKeyRingProvisioning(binding));
        Record(l,next,"OUTCOME_UNKNOWN");Assert.False(l.IsCurrentBrowserKeyRingProvisioning(next));
    }
    [Theory]
    [InlineData("REPAIR")]
    [InlineData("UNINSTALL")]
    public void LaterLifecycleIntentInvalidatesReceipt(string action)
    {
        var l=Ledger();Apply(l);
        l.RecordManagerChange(Guid.NewGuid(),action,"PREPARED",null,null,()=>Admin,()=>true,Now);
        Assert.False(l.IsCurrentBrowserKeyRingProvisioning(binding));
    }
    [Fact]
    public void UnavailableRetainedStorageFailsClosed()
    {
        var l=Ledger();Apply(l);storage=false;
        Assert.False(l.IsCurrentBrowserKeyRingProvisioning(binding));
        Assert.False(new OperationLedger(Db).IsCurrentBrowserKeyRingProvisioning(binding));
    }
    [Fact]
    public void ApprovalDeniedBeforeRecording()
    {
        var l=Ledger();
        Assert.Throws<UnauthorizedAccessException>(()=>l.RecordBrowserKeyRingProvisioning(binding,"PREPARED",()=>Admin,()=>false,Now));
        Assert.False(l.IsCurrentBrowserKeyRingProvisioning(binding));
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
