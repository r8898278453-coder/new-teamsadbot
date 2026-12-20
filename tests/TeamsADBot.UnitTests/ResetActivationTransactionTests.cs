using TeamsADBot.Core.Audit;
using TeamsADBot.Core.Configuration;
using TeamsADBot.Core.Handover;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class ResetActivationTransactionTests:IDisposable
{
    private sealed class Paths:IProtectedPathVerifier
    {
        public bool Approved=true;
        public bool IsApproved(string path,bool directory)=>Approved;
    }
    private sealed class Clock(ResetActivationTransactionTests owner):TimeProvider
    {public override DateTimeOffset GetUtcNow()=>owner.time;}
    private readonly string folder=Path.Combine(Path.GetTempPath(),"teamsadbot-reset-tx-"+Guid.NewGuid().ToString("N"));
    private string Db=>Path.Combine(folder,"audit.db");
    private string MarkerPath=>Path.Combine(folder,"emergency-write-stop");
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private const string Admin="S-1-5-21-1-2-3-1001",Service="S-1-5-21-1-2-3-1002",Other="S-1-5-21-1-2-3-1003";
    private readonly Paths paths=new();
    private readonly BrowserKeyRingBinding ring=new(Guid.NewGuid(),Guid.NewGuid(),Service,new string('A',64),
        Guid.NewGuid(),new string('B',64));
    private readonly ResetPilotBinding binding;
    private DateTimeOffset time=Now;
    private bool approved=true,ownership=true,storage=true;
    private string actor=Admin;

    public ResetActivationTransactionTests()
    {
        binding=new(Guid.NewGuid(),4,new string('C',64),new string('D',64),new string('E',64),ring,
            Guid.NewGuid(),Now,Now.AddMinutes(30));
        System.IO.Directory.CreateDirectory(folder);
        using(var file=new FileStream(Db,FileMode.CreateNew,FileAccess.Write,FileShare.None)){}
        var l=new OperationLedger(Db);l.InitializeFreshEmpty();l.PrepareFreshRetainedSidecars();
        File.WriteAllBytes(MarkerPath,[1]);
        l=Ledger();
        l.RecordBrowserKeyRingProvisioning(ring,"PREPARED",()=>Admin,()=>true,Now);
        l.RecordBrowserKeyRingProvisioning(ring,"APPLIED",()=>Admin,()=>true,Now);
    }
    private OperationLedger Ledger()=>OperationLedger.ForRetainedStorage(Db,()=>storage);
    private UnlockActivationMarker Marker()=>new(folder,paths);
    private ResetActivationResult Run(long fence=0,Func<bool>? current=null)=>
        ResetActivationTransaction.Execute(Ledger(),binding,fence,Admin,Marker(),()=>actor,
            current??(()=>approved),()=>ownership,new Clock(this));
    private bool Receipt(string? receipt)=>receipt is not null&&Ledger().IsCurrentResetActivation(binding,0,Admin,receipt,time);

    [Fact]
    public void SuccessReturnsOnlyExactDurableReceiptForAcknowledgement()
    {
        var r=Run();
        Assert.True(r.ReadyForServiceAcknowledgement);Assert.False(r.PersistedStop);
        Assert.True(Marker().ConfirmReleased());Assert.True(Receipt(r.AppliedReceiptId));Assert.Null(r.TerminalReceiptId);
    }
    [Fact]
    public void ReplayCannotReleaseStoppedMarker()
    {
        Assert.True(Run().ReadyForServiceAcknowledgement);
        File.WriteAllBytes(MarkerPath,[1]);var r=Run();
        Assert.False(r.ReadyForServiceAcknowledgement);Assert.True(r.PersistedStop);
    }
    [Fact]
    public void AlreadyReleasedMarkerIsNotAdopted()
    {
        File.WriteAllBytes(MarkerPath,[0]);var r=Run();
        Assert.False(r.ReadyForServiceAcknowledgement);Assert.False(r.PersistedStop);
        Assert.True(Marker().ConfirmReleased());Assert.Null(r.AppliedReceiptId);
    }
    [Fact]
    public void MissingMarkerNeverCreated()
    {
        File.Delete(MarkerPath);var r=Run();
        Assert.False(r.ReadyForServiceAcknowledgement);Assert.False(r.PersistedStop);Assert.False(File.Exists(MarkerPath));
    }
    [Theory]
    [InlineData("approval")]
    [InlineData("owner")]
    [InlineData("actor")]
    [InlineData("expiry")]
    [InlineData("storage")]
    public void MissingInitialEvidenceNeverReleases(string mode)
    {
        switch(mode)
        {
            case "approval":approved=false;break;
            case "owner":ownership=false;break;
            case "actor":actor=Other;break;
            case "expiry":time=Now.AddMinutes(30);break;
            case "storage":storage=false;break;
        }
        var r=Run();Assert.False(r.ReadyForServiceAcknowledgement);Assert.True(r.PersistedStop);
        Assert.True(Marker().ConfirmStopped());Assert.Null(r.AppliedReceiptId);
    }
    [Fact]
    public void StaleEmergencyFenceNeverReleases()
    {
        Ledger().RecordEmergencyDisable(()=>Admin,()=>true,()=>true,Now);
        var r=Run();Assert.False(r.ReadyForServiceAcknowledgement);Assert.True(r.PersistedStop);
    }
    [Fact]
    public void RevokedKeyRingNeverReleases()
    {
        Ledger().RecordBrowserKeyRingProvisioning(ring with{ProvisioningId=Guid.NewGuid()},"PREPARED",()=>Admin,()=>true,Now);
        var r=Run();Assert.False(r.ReadyForServiceAcknowledgement);Assert.True(r.PersistedStop);
    }
    [Theory]
    [InlineData("approval")]
    [InlineData("storage")]
    [InlineData("ownership")]
    public void RevocationAfterReleaseNeverAcknowledges(string mode)
    {
        // Fixture-only fault injection via nonblocking read observation.
        // The exclusive handle rejects the observation; production current
        // callbacks must not attempt marker data reads.
        bool Current()
        {
            if(Marker().ConfirmReleased())
            {
                if(mode=="approval")approved=false;
                if(mode=="storage")storage=false;
                if(mode=="ownership")ownership=false;
            }
            return approved;
        }
        var r=Run(current:Current);
        Assert.False(r.ReadyForServiceAcknowledgement);Assert.Null(r.AppliedReceiptId);
        Assert.Equal(mode!="ownership",r.PersistedStop);
        if(mode!="ownership")Assert.True(Marker().ConfirmStopped());
    }
    [Fact]
    public void UnapprovedMarkerPathRemainsUntouched()
    {
        paths.Approved=false;var r=Run();
        Assert.False(r.ReadyForServiceAcknowledgement);Assert.False(r.PersistedStop);
        Assert.Equal(new byte[]{1},File.ReadAllBytes(MarkerPath));
    }
    public void Dispose()=>System.IO.Directory.Delete(folder,true);
}
