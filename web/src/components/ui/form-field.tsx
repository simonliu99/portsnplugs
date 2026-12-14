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

export function FormField({ label, mono, className, id, as, ...props }: ControlProps & {
  label: ReactNode;
  mono?: boolean;
}) {
  const generatedId = useId();
  const control = { id: id ?? generatedId, className: cn(mono && 'font-mono', className) };

  let input;
  if (as === 'select') {
    input = <NativeSelect {...props as ComponentProps<typeof NativeSelect>} {...control} />;
  } else if (as === 'textarea') {
    input = <Textarea {...props as ComponentProps<typeof Textarea>} {...control} />;
  } else {
    input = <Input {...props as ComponentProps<typeof Input>} {...control} />;
  }

  return (
    <Field className="min-w-0 gap-2">
      <FieldLabel htmlFor={control.id}>{label}</FieldLabel>
      {input}
    </Field>
  );
}
