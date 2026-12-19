// Node kinds: name, shape, size and colour, shared by the map and the globe.

export type Shape = "ellipse" | "diamond" | "round-rectangle" | "triangle" | "hexagon" | "star" | "rectangle"
export type Kind = { name: string, shape: Shape, light: string, dark: string, size: number }

// Three validated categorical hues (all-pairs, light and dark: dataviz validator) for the three kinds
// that matter most; every other kind is a neutral ink, and every kind also has its own shape, so
// identity never rests on colour alone. Vulnerabilities use the reserved critical red.
export const KINDS: Record<string, Kind> = {
  RootDomain: { name: "Host", shape: "ellipse", light: "#257de0", dark: "#338ced", size: 22 },
  Subdomain: { name: "Host", shape: "ellipse", light: "#257de0", dark: "#338ced", size: 16 },
  ThirdPartyVendor: { name: "Third party", shape: "diamond", light: "#f47230", dark: "#e76624", size: 20 },
  Technology: { name: "Technology", shape: "round-rectangle", light: "#00b894", dark: "#00a888", size: 17 },
  Vulnerability: { name: "Vulnerability", shape: "star", light: "#dc3c3d", dark: "#dc3c3d", size: 24 },
  APIEndpoint: { name: "API", shape: "triangle", light: "#5f5f5f", dark: "#a3a3a3", size: 16 },
  TLSCertificate: { name: "Certificate", shape: "hexagon", light: "#9a9a9a", dark: "#7a7a7a", size: 15 },
  IPAddress: { name: "IP address", shape: "ellipse", light: "#c4c4c4", dark: "#555555", size: 11 },
  Organisation: { name: "Organisation", shape: "rectangle", light: "#111111", dark: "#ededed", size: 22 },
}
export const FALLBACK: Kind = { name: "Other", shape: "ellipse", light: "#9a9a9a", dark: "#7a7a7a", size: 14 }
export const kind = (label: string) => KINDS[label] ?? FALLBACK

export function darkTheme(): boolean {
  const set = document.documentElement.dataset.theme
  return set ? set === "dark" : matchMedia("(prefers-color-scheme: dark)").matches
}

export function Glyph({ k, dark }: { k: Kind, dark: boolean }) {
  const fill = dark ? k.dark : k.light
  const s = 14, c = s / 2
  const shapes: Record<Shape, React.ReactNode> = {
    ellipse: <circle cx={c} cy={c} r={k.size < 14 ? 3.5 : 6} fill={fill} />,
    diamond: <polygon points={`${c},1 13,${c} ${c},13 1,${c}`} fill={fill} />,
    "round-rectangle": <rect x="2" y="2" width="10" height="10" rx="2.5" fill={fill} />,
    triangle: <polygon points={`${c},1 13,13 1,13`} fill={fill} />,
    hexagon: <polygon points="4,1.5 10,1.5 13,7 10,12.5 4,12.5 1,7" fill={fill} />,
    star: <polygon points="7,0.5 8.8,5 13.5,5.2 9.8,8.2 11,13 7,10.3 3,13 4.2,8.2 0.5,5.2 5.2,5" fill={fill} />,
    rectangle: <rect x="2" y="2" width="10" height="10" fill={fill} />,
  }
  return <svg width={s} height={s} viewBox={`0 0 ${s} ${s}`} aria-hidden="true">{shapes[k.shape]}</svg>
}

