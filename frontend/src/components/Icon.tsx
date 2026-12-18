const symbols = {
  overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  table: "M3 5h18v14H3z M3 10h18 M3 15h18 M9 5v14",
  graph: "M12 7a2.5 2.5 0 1 1 0-5 2.5 2.5 0 1 1 0 5 M5 21a2.5 2.5 0 1 1 0-5 2.5 2.5 0 1 1 0 5 M19 21a2.5 2.5 0 1 1 0-5 2.5 2.5 0 1 1 0 5 M6 16l5-9 M13 7l5 9 M8 18.5h8",
  shield: "M12 2l8 3v6c0 5-4 9-8 11-4-2-8-6-8-11V5z M9 11l2 2 4-4",
  alert: "M12 3 2.4 20h19.2z M12 9v4 M12 16v.2",
  clock: "M21 12a9 9 0 1 1-9-9 9 9 0 0 1 9 9 M12 7v5l3 2",
  calendar: "M4 5h16v16H4z M4 10h16 M8 3v4 M16 3v4",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0 M15 15l6 6",
  chevron: "m9 6 6 6-6 6",
  down: "m6 9 6 6 6-6",
  layers: "m12 3 10 5-10 5L2 8z M2 12l10 5 10-5 M2 16l10 5 10-5",
  server: "M3 4h18v6H3z M3 14h18v6H3z M7 7h1 M7 17h1",
  globe: "M21 12a9 9 0 1 1-9-9 9 9 0 0 1 9 9 M3 12h18 M12 3c-5 5-5 13 0 18 5-5 5-13 0-18",
  vendor: "M4 21V4h11v17 M15 11h5v10 M2 21h20 M8 8h3 M8 12h3 M8 16h3",
  code: "m7 6-5 6 5 6 M17 6l5 6-5 6 M14 3l-4 18",
  eye: "M2 12s4-7 10-7c6 0 10 7 10 7s-4 7-10 7C6 19 2 12 2 12 M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
  flag: "M5 21V4h10l-.5 3H20l-2 4 2 4h-9l.5-3H5",
  arrow: "M4 12h15 M13 6l6 6-6 6",
  close: "m6 6 12 12 M18 6 6 18",
  filter: "M3 6h18 M6 12h12 M9 18h6",
}
export type SymbolName = keyof typeof symbols

export function Icon({ name, size = 18 }: { name: SymbolName, size?: number }) {
  return <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none"
    stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round">
    <path d={symbols[name]} />
  </svg>
}

export function Brand() {
  return <div className="brand">
    <svg width="34" height="34" viewBox="0 0 34 34" fill="none" aria-hidden="true">
      <path d="M5 8 17 27 29 8 17 14 5 8Z" stroke="#43d5b7" strokeWidth="3" strokeLinejoin="round"/>
      <path d="M17 14V26" stroke="#43d5b7" strokeWidth="2.5"/>
      {[[5,8],[29,8],[17,27],[17,14]].map(([x,y]) =>
        <circle key={x + "-" + y} cx={x} cy={y} r="3.5" fill="#101f34" stroke="#60efd1" strokeWidth="2.5"/>)}
    </svg>VigilGraph
  </div>
}
