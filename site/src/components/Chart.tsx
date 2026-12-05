import React, {useCallback} from 'react';

interface ChartProps {
  src: string;
  alt: string;
}

// A chart from docs/img that opens full size in the lightbox
// (src/theme/Root.tsx).
export default function Chart({src, alt}: ChartProps): React.ReactElement {
  const open = useCallback(
    (e: React.MouseEvent) => {
      e.preventDefault();
      const lb = document.getElementById('lightbox');
      const img = lb?.querySelector('img');
      if (lb && img) {
        img.src = src;
        img.alt = alt;
        lb.classList.add('open');
      }
    },
    [src, alt],
  );
  return (
    <a href={src} className="plot-link" onClick={open}>
      <img src={src} alt={alt} />
    </a>
  );
}
