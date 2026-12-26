using DiagSpan.Core.Audit;

namespace DiagSpan.Mcp;

internal interface IMcpRequestJournal
{
    void Record(RequestTrace entry);
    IReadOnlyList<RequestTrace> Snapshot();
}

internal sealed class RequestJournalAdapter(RequestJournal inner) : IMcpRequestJournal
{
    public void Record(RequestTrace entry) => inner.Record(entry);
    public IReadOnlyList<RequestTrace> Snapshot() => inner.Snapshot();
}
