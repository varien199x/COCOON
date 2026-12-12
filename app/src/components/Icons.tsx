// COCOON v4 icons. 16px grid, 1.3px stroke, square caps, currentColor.
// Styling comes from .icon / .mark in styles.css, so no inline styles (CSP-safe).
import type { SVGProps } from 'react';

type P = SVGProps<SVGSVGElement>;
const Svg = ({ className = 'icon', children, ...p }: P) => (
  <svg className={className} viewBox="0 0 16 16" aria-hidden="true" {...p}>{children}</svg>
);

export const CocoonArchMark = (p: P) => (
  <svg className="mark" viewBox="0 0 16 16" role="img" aria-label="COCOON" {...p}><path d="M2.5 14V7.5a5.5 5.5 0 0 1 11 0V14" /><path className="mark-in" d="M6 14V8a2 2 0 0 1 4 0v6" /></svg>
);
export const ShieldCheckIcon = (p: P) => <Svg {...p}><path d="M8 1.8l5 1.8v4.2c0 3.1-2 5.3-5 6.4-3-1.1-5-3.3-5-6.4V3.6z" /><path d="M5.8 8.1l1.6 1.6 3-3.2" /></Svg>;
export const LockIcon = (p: P) => <Svg {...p}><path d="M3.5 7.5h9v6h-9z" /><path d="M5.5 7.5V5a2.5 2.5 0 0 1 5 0v2.5" /></Svg>;
export const RefreshIcon = (p: P) => <Svg {...p}><path d="M13 8a5 5 0 1 1-1.6-3.7" /><path d="M12 1.4v3.1H8.9" /></Svg>;
export const TerminalIcon = (p: P) => <Svg {...p}><path d="M2.5 4.5L6 8l-3.5 3.5" /><path d="M8 11.5h5.5" /></Svg>;
export const DownloadIcon = (p: P) => <Svg {...p}><path d="M8 2v8.5" /><path d="M4.5 7L8 10.5 11.5 7" /><path d="M2.5 13.5h11" /></Svg>;
export const UploadIcon = (p: P) => <Svg {...p}><path d="M8 10.5V2" /><path d="M4.5 5.5L8 2l3.5 3.5" /><path d="M2.5 13.5h11" /></Svg>;
export const CopyIcon = (p: P) => <Svg {...p}><path d="M5.5 5.5h8v8h-8z" /><path d="M10.5 5.5v-3h-8v8h3" /></Svg>;
export const CheckIcon = (p: P) => <Svg {...p}><path d="M2.5 8.5L6 12l7.5-8" /></Svg>;
export const SendIcon = (p: P) => <Svg {...p}><path d="M14 2L2 7l5 2 2 5z" /><path d="M14 2L7 9" /></Svg>;
export const AlertIcon = (p: P) => <Svg {...p}><path d="M8 1.9a6.1 6.1 0 1 0 0 12.2 6.1 6.1 0 0 0 0-12.2z" /><path d="M8 4.8v4" /><path d="M8 11.1v.1" /></Svg>;
export const CloseIcon = (p: P) => <Svg {...p}><path d="M3.5 3.5l9 9" /><path d="M12.5 3.5l-9 9" /></Svg>;
export const PaperclipIcon = (p: P) => <Svg {...p}><path d="M13 7.5l-5.1 5.1a3 3 0 0 1-4.3-4.3l5.5-5.5a2 2 0 0 1 2.9 2.9l-5.4 5.4a1 1 0 0 1-1.5-1.5L9.8 5" /></Svg>;
export const RadioIcon = (p: P) => <Svg {...p}><path d="M8 7.9v.2" /><path d="M5.5 5.5a3.5 3.5 0 0 0 0 5" /><path d="M10.5 5.5a3.5 3.5 0 0 1 0 5" /><path d="M3.4 3.4a6.5 6.5 0 0 0 0 9.2" /><path d="M12.6 3.4a6.5 6.5 0 0 1 0 9.2" /></Svg>;
export const CpuIcon = (p: P) => <Svg {...p}><path d="M4.5 4.5h7v7h-7z" /><path d="M6.8 6.8h2.4v2.4H6.8z" /><path d="M6.5 2v2.5M9.5 2v2.5M6.5 11.5V14M9.5 11.5V14M2 6.5h2.5M2 9.5h2.5M11.5 6.5H14M11.5 9.5H14" /></Svg>;
export const ShareLinkIcon = (p: P) => <Svg {...p}><path d="M7 4.6l1.3-1.3a3.1 3.1 0 0 1 4.4 4.4L11.4 9" /><path d="M9 11.4l-1.3 1.3a3.1 3.1 0 0 1-4.4-4.4L4.6 7" /><path d="M6 10l4-4" /></Svg>;
export const SlidersIcon = (p: P) => <Svg {...p}><path d="M4 2v4M4 9v5M8 2v6M8 11v3M12 2v2M12 7v7" /><path d="M2.5 7.5h3M6.5 9.5h3M10.5 5.5h3" /></Svg>;
export const FileIcon = (p: P) => <Svg {...p}><path d="M3.5 1.5h6l3 3v10h-9z" /><path d="M9.5 1.5v3h3" /></Svg>;
export const PackageIcon = (p: P) => <Svg {...p}><path d="M8 1.5l5.5 3v7L8 14.5l-5.5-3v-7z" /><path d="M2.5 4.5L8 7.5l5.5-3" /><path d="M8 7.5v7" /></Svg>;
