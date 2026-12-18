using System.Runtime.Versioning;
using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;
[SupportedOSPlatform("windows")]
public sealed class BrowserKeyRingDpapiTests
{
    [Fact]
    public void CurrentUserRoundtripInWindowsFixture()=>Assert.True(BrowserKeyRingDpapi.Probe(()=>true));
    [Fact]
    public void RevocationBeforeProbeDenies()=>Assert.False(BrowserKeyRingDpapi.Probe(()=>false));
    [Fact]
    public void RevocationDuringProbeDenies()
    {
        int checks=0;Assert.False(BrowserKeyRingDpapi.Probe(()=>++checks==1));
    }
    [Fact]
    public void UnavailableApprovalDenies()=>Assert.False(BrowserKeyRingDpapi.Probe(()=>throw new IOException("fixture")));
}
