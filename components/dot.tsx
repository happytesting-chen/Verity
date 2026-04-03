import clsx from 'clsx'

const styles = {
  base: ['h-1.75 w-1.75 rounded-full'],
  unknown: ['bg-muted'],
  online: ['bg-green shadow-[0_0_6px_#00ff88] animate-pulse'],
  offline: ['bg-red'],
}

type DotProps = {
  status: boolean | undefined
  className?: string
} & React.ComponentPropsWithoutRef<'div'>

export const Dot = ({ status, className, ...props }: DotProps) => {
  return (
    <div
      {...props}
      className={clsx(
        className,
        styles.base,
        status == undefined
          ? styles.unknown
          : status
            ? styles.online
            : styles.offline
      )}
    />
  )
}
