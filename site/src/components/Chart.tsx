import React, {useCallback} from 'react';
import {useColorMode} from '@docusaurus/theme-common';
import ThemedImage from '@theme/ThemedImage';

interface ChartProps {
  // The light drawing (docs/img/<name>.png).
  src: string;
  // The dark drawing (docs/img/<name>-dark.png).
  dark: string;
  alt: string;
}

// A chart from docs/img, drawn for the visitor's theme, that opens full
// size in the lightbox (src/theme/Root.tsx).
export default function Chart({src, dark, alt}: ChartProps): React.ReactElement {
  const {colorMode} = useColorMode();
  const current = colorMode === 'dark' ? dark : src;
  const open = useCallback(
    (e: React.MouseEvent) => {
      e.preventDefault();
      const lb = document.getElementById('lightbox');
      const img = lb?.querySelector('img');
      if (lb && img) {
        img.src = current;
        img.alt = alt;
        lb.classList.add('open');
      }
    },
    [current, alt],
  );
  return (
    <a href={current} className="plot-link" onClick={open}>
      <ThemedImage sources={{light: src, dark}} alt={alt} />
    </a>
  );
}
