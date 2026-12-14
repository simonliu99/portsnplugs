import type { ComponentProps } from 'react';
import { Button } from './button';

export function AppButton({ loading, disabled, 'aria-busy': ariaBusy, ...props }:
  ComponentProps<typeof Button> & { loading?: boolean }) {
  return <Button {...props} aria-busy={loading || ariaBusy} disabled={loading || disabled} />;
}
