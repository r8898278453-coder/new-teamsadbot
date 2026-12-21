using System.IO;
using System.Text.Json.Nodes;
using System.Text;
using System.Security.Cryptography;
using TeamsADBot.Core.Handover;
using TeamsADBot.Core.Teams;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class G09EvidenceTests
{
    private static readonly DateTimeOffset Now=new(2026,1,1,0,0,0,TimeSpan.Zero);
    private static readonly UnlockPilotScope Scope=new("FIXTURE","S-1-5-21-1-2-3-1001",Guid.NewGuid(),
        new string('A',64),new string('B',64),Guid.NewGuid(),new string('C',64),Now.AddMinutes(40));
    private static readonly Uri Origin=new("https://fixture.ngrok-free.app/");
    private static string Id()=>Guid.NewGuid().ToString("D");
    private static JsonObject Record()=>new()
    {
        ["version"]=1,["mode"]="G09_BROWSER_HANDOVER",["provisioningId"]=Id(),["g09Reference"]=Id(),
        ["installationId"]=Scope.InstallationId.ToString("D"),["serviceSid"]=Scope.ServiceSid,
        ["artifactSha256"]=Scope.ArtifactSha256,["runtimePackageSha256"]=Scope.RuntimePackageSha256,
        ["tunnelApprovalSha256"]=Scope.TunnelApprovalSha256,["origin"]=Origin.AbsoluteUri,
        ["issuedUtc"]=Now.ToString("O"),["expiresUtc"]=Now.AddMinutes(30).ToString("O"),
        ["providerCredentialPath"]=Id(),["identity"]=Id(),["csrf"]=Id(),["expiry"]=Id(),["revocation"]=Id(),["noLeak"]=Id()
    };
    private static byte[] Bytes(JsonObject r)=>Encoding.UTF8.GetBytes(r.ToJsonString());
    [Fact]
    public void ExactBytesBindIndependentApproval()
    {
        var bytes=Bytes(Record());var e=G09Evidence.Parse(bytes,Scope,Origin,Now);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(bytes)),e.Binding.ApprovalSha256);
        Assert.Equal(Scope.InstallationId,e.Binding.InstallationId);
        Assert.Equal(Now.AddMinutes(30),e.ExpiresUtc);
    }
    [Theory]
    [InlineData("providerCredentialPath")]
    [InlineData("identity")]
    [InlineData("csrf")]
    [InlineData("expiry")]
    [InlineData("revocation")]
    [InlineData("noLeak")]
    public void MissingEvidenceDenied(string field)
    {
        var r=Record();r.Remove(field);
        Assert.Throws<InvalidDataException>(()=>G09Evidence.Parse(Bytes(r),Scope,Origin,Now));
    }
    [Theory]
    [InlineData("installationId")]
    [InlineData("serviceSid")]
    [InlineData("artifactSha256")]
    [InlineData("runtimePackageSha256")]
    [InlineData("tunnelApprovalSha256")]
    [InlineData("origin")]
    public void MismatchedScopeDenied(string field)
    {
        var r=Record();r[field]=Id();
        Assert.Throws<InvalidDataException>(()=>G09Evidence.Parse(Bytes(r),Scope,Origin,Now));
    }
    [Fact]
    public void DuplicateReferenceDenied()
    {
        var r=Record();r["csrf"]=r["identity"]!.GetValue<string>();
        Assert.Throws<InvalidDataException>(()=>G09Evidence.Parse(Bytes(r),Scope,Origin,Now));
    }
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(41)]
    [InlineData(61)]
    public void InvalidExpiryDenied(int minutes)
    {
        var r=Record();r["expiresUtc"]=Now.AddMinutes(minutes).ToString("O");
        Assert.Throws<InvalidDataException>(()=>G09Evidence.Parse(Bytes(r),Scope,Origin,Now));
    }
    [Fact]
    public void DuplicatePropertyDenied()
    {
        var json=Record().ToJsonString();var bytes=Encoding.UTF8.GetBytes("{\"version\":1,"+json[1..]);
        Assert.Throws<InvalidDataException>(()=>G09Evidence.Parse(bytes,Scope,Origin,Now));
    }
    [Fact]
    public void OversizedEvidenceDenied()=>Assert.Throws<InvalidDataException>(()=>
        G09Evidence.Parse(new byte[G09Evidence.MaxBytes+1],Scope,Origin,Now));
    [Fact]
    public void UnapprovedOriginDenied()
    {
        var r=Record();var origin=new Uri("https://example.invalid/");r["origin"]=origin.AbsoluteUri;
        Assert.Throws<InvalidDataException>(()=>G09Evidence.Parse(Bytes(r),Scope,origin,Now));
    }
}
