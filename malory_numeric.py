"""Optional numeric comparisons over aligned, little-endian PS2 and Xbox snapshots."""
import array
import math


def number(text):
    value = float(str(text).strip().replace(',', '.'))
    if not math.isfinite(value):
        raise ValueError('Enter a finite number')
    return value


def match(snapshot, previous, candidates, width, floating, args):
    kind = args['comparison']
    view = 'f' if floating else {1: 'B', 2: 'H', 4: 'I'}[width]
    now = memoryview(snapshot).cast(view)
    if kind == 'percent':
        if previous is None or len(previous) != len(snapshot):
            raise ValueError('Percentage needs a previous snapshot')
        old = memoryview(previous).cast(view)
        change = number(args.get('percent')) / 100
        if change == 0:
            raise ValueError('Use Same for zero change')
        def matches(i):
            a, b = old[i], now[i]
            if not a or not math.isfinite(a) or not math.isfinite(b):
                return False
            delta = (b - a) / abs(a)
            return delta >= change if change > 0 else delta <= change
        return array.array('I', (pos for pos in candidates if matches(pos // width)))
    if kind == 'rounded' and floating:
        center = number(args.get('value'))
        if not center.is_integer():
            raise ValueError('Rounded searches need a whole display number')
        low, high = center - 0.5, center + 0.5
        return array.array('I', (pos for pos in candidates if low <= now[pos // width] < high))
    if kind != 'range':
        raise ValueError('Unsupported comparison')
    low, high = number(args.get('low')), number(args.get('high'))
    if low > high:
        raise ValueError('Minimum exceeds maximum')
    return array.array('I', (pos for pos in candidates if low <= now[pos // width] <= high))
