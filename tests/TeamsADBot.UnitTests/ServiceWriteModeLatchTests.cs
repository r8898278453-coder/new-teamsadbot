using TeamsADBot.Core.Configuration;
using Xunit;

namespace TeamsADBot.UnitTests;
public sealed class ServiceWriteModeLatchTests
{
    [Theory]
    [InlineData(ServiceWriteMode.Unlock,ServiceWriteMode.Reset)]
    [InlineData(ServiceWriteMode.Reset,ServiceWriteMode.Unlock)]
    [InlineData(ServiceWriteMode.Unlock,ServiceWriteMode.Unlock)]
    [InlineData(ServiceWriteMode.Reset,ServiceWriteMode.Reset)]
    public void OnlyFirstConstructionWins(ServiceWriteMode first,ServiceWriteMode second)
    {
        var latch=new ServiceWriteModeLatch();
        Assert.Null(latch.Current);
        Assert.True(latch.TryClaim(first));
        Assert.False(latch.TryClaim(second));
        Assert.Equal<ServiceWriteMode?>(first,latch.Current);
    }
    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(3)]
    public void InvalidModeCannotReserveProcess(int value)
    {
        var latch=new ServiceWriteModeLatch();
        Assert.False(latch.TryClaim((ServiceWriteMode)value));
        Assert.Null(latch.Current);
        Assert.True(latch.TryClaim(ServiceWriteMode.Reset));
    }
    [Fact]
    public async Task ConcurrentConstructionHasOneWinner()
    {
        var latch=new ServiceWriteModeLatch();
        var results=await Task.WhenAll(Enumerable.Range(0,32).Select(i=>Task.Run(()=>
        {
            var mode=i%2==0?ServiceWriteMode.Unlock:ServiceWriteMode.Reset;
            return (Mode:mode,Won:latch.TryClaim(mode));
        })));
        var winner=Assert.Single(results.Where(x=>x.Won));
        Assert.Equal<ServiceWriteMode?>(winner.Mode,latch.Current);
    }
}
