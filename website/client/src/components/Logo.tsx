/**
 * The DockPanel mark: one solid block (the product is one file) with a slot cut
 * from it. Drawn in the page's green, with the slot in the paper colour. The
 * favicon keeps the brighter green so it stays visible in a dark tab bar.
 */
export function Logo({ className = 'h-6 w-6' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      className={className}
      role="img"
      aria-label="DockPanel"
      fill="none"
    >
      {/* The block. One solid form — the product is one file. */}
      <path
        d="M4 2h16v20H4z"
        className="fill-green"
      />
      {/* The slot. A single unit pulled out of the stack, which is also the
          gap in a caret. Cut from the block rather than drawn on top of it,
          so the mark stays legible when it is 16px in a browser tab. */}
      <path
        d="M8 13h8v3H8z"
        className="fill-paper"
      />
    </svg>
  );
}
