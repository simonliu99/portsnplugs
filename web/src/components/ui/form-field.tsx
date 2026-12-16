import { cn } from 'cn';
import { useId, type ComponentProps, type ReactNode } from 'react';
import { Field, FieldLabel } from './field';
import { Input } from './input';
import { NativeSelect } from './native-select';
import { Textarea } from './textarea';

type ControlProps =
  | ({ as?: 'input' } & ComponentProps<typeof Input>)
  | ({ as: 'select' } & ComponentProps<typeof NativeSelect>)
  | ({ as: 'textarea' } & ComponentProps<typeof Textarea>);

export function FormField({ label, mono, className, id, as, error, ...props }: ControlProps & {
  label: ReactNode;
  mono?: boolean;
  error?: string;
}) {
  const generatedId = useId();
  const control = { id: id ?? generatedId, className: cn(mono && 'font-mono', className) };
  const errorId = control.id + '-error';
  const accessibility = error ? {
    'aria-invalid': true as const,
    'aria-describedby': [props['aria-describedby'], errorId].filter(Boolean).join(' '),
  } : {};

  let input;
  if (as === 'select') {
    input = <NativeSelect {...props as ComponentProps<typeof NativeSelect>} {...control} {...accessibility} />;
  } else if (as === 'textarea') {
    input = <Textarea {...props as ComponentProps<typeof Textarea>} {...control} {...accessibility} />;
  } else {
    input = <Input {...props as ComponentProps<typeof Input>} {...control} {...accessibility} />;
  }

  return (
    <Field className="min-w-0 gap-2">
      <FieldLabel htmlFor={control.id}>{label}</FieldLabel>
      {input}
      {error && <p id={errorId} className="text-sm text-destructive">{error}</p>}
    </Field>
  );
}
