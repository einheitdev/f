import React, {useEffect, useRef} from 'react';
import clsx from 'clsx';
import {drive} from '@site/src/components/packets/driver';
import {fieldRenderer, type ShapeName} from
  '@site/src/components/packets/field';

export type {ShapeName};

interface PacketFieldProps {
  /** hero, wall (the firewall), layers (a policy), cluster (Kubernetes). */
  shape: ShapeName;
  /** The box's class; the box sets the size, the canvas fills it. */
  className?: string;
  /** Another seed draws another arrangement of the same shape. */
  seed?: number;
  /** The CSS variable for the glyphs, for an inverted section. */
  inkVar?: string;
  /** The CSS variable for the ground under it, for an inverted section. */
  paperVar?: string;
}

/**
 * A small world of see-through glyph clouds (packets and what they
 * meet) under a slowly swaying view, the site's illustration.
 * Decorative: the canvas is hidden from assistive technology. It draws
 * only in the browser (an effect), pauses off screen and in a hidden
 * tab, and is a still for visitors who prefer reduced motion.
 */
export default function PacketField({
  shape,
  className,
  seed,
  inkVar,
  paperVar,
}: PacketFieldProps): React.ReactElement {
  const ref = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) {
      return undefined;
    }
    const player = drive(canvas, fieldRenderer(shape, seed), {
      inkVar, paperVar, stillTime: 18, startTime: 18,
    });
    return () => player.stop();
  }, [shape, seed, inkVar, paperVar]);
  return (
    <div className={clsx('e-field', `e-field--${shape}`, className)}>
      <canvas ref={ref} className="e-field__canvas" aria-hidden="true" />
    </div>
  );
}
