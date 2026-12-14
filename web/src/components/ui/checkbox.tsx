import { cn } from 'cn';
import { useId, type ComponentProps, type ReactNode } from 'react';
import { Label } from './label';

export function Checkbox({ label, id, className, ...props }: Omit<ComponentProps<'input'>, 'type'> & {
  label: ReactNode;
}) {
  const generatedId = useId();
  const inputId = id ?? generatedId;
  return (
    <Label htmlFor={inputId} className="w-fit cursor-pointer leading-normal">
      <input
        {...props}
        id={inputId}
        type="checkbox"
        className={cn('size-4 shrink-0 accent-primary disabled:opacity-50', className)}
      />
      {label}
    </Label>
  );
}
