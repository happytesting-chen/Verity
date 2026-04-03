export const EmptyState = () => {
  return (
    <div className="text-muted px-5 py-15 text-center font-mono">
      <div className="mb-5 text-[4em] opacity-40">🛡️</div>
      <p className="text-[0.9em] leading-[1.8]">
        Enter a target IP or subnet and click <strong>Start Audit</strong>.
        <br />
        <br />
        Or use <strong>Scan Local Network</strong> to discover devices.
        <br />
        <br />
        Use <strong>Static Analyser</strong> for evidence-based checks on the 8
        provisions
        <br />
        not assessable via network scanning.
      </p>
    </div>
  )
}
