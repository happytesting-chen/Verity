import * as Headless from '@headlessui/react'
import clsx from 'clsx'

export const Input = ({
  className,
  ...props
}: {
  className?: string
} & Omit<Headless.InputProps, 'className'>) => {
  return (
    <Headless.Input
      className={clsx(
        className,
        'bg-bg border-border2 text-text placeholder:text-muted focus:border-accent w-full rounded-md border px-2.75 py-2 font-mono text-[0.78em] transition-colors outline-none'
      )}
      {...props}
    />
  )
}
