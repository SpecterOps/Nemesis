import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';

/** @param {{ children: React.ReactNode, content: React.ReactNode }} props */
const Tooltip = ({ children, content }) => {
  const [isVisible, setIsVisible] = useState(false);
  const [position, setPosition] = useState('right');
  // Where the tooltip's anchor is in the window: the tooltip is drawn on the page itself, so a scrolling table or a
  // dialog around the anchor can't clip or cover it
  const [anchor, setAnchor] = useState({ top: 0, left: 0 });
  const tooltipRef = useRef(/** @type {HTMLDivElement | null} */ (null));
  const containerRef = useRef(/** @type {HTMLDivElement | null} */ (null));

  const calculatePosition = () => {
    if (!tooltipRef.current || !containerRef.current) return;

    const container = containerRef.current.getBoundingClientRect();
    const viewport = {
      width: window.innerWidth,
      height: window.innerHeight
    };

    // Check if there's enough space in each direction
    const spaceAbove = container.top;
    const spaceBelow = viewport.height - container.bottom;
    const spaceLeft = container.left;
    const spaceRight = viewport.width - container.right;

    // Find the direction with most space, with preference for right position
    const spaces = [
      { direction: 'right', space: spaceRight * 1.5 }, // Prioritize right position
      { direction: 'left', space: spaceLeft },
      { direction: 'top', space: spaceAbove },
      { direction: 'bottom', space: spaceBelow }
    ];

    const bestPosition = spaces.reduce((prev, current) =>
      current.space > prev.space ? current : prev
    );

    setPosition(bestPosition.direction);
    const middleX = container.left + container.width / 2;
    const middleY = container.top + container.height / 2;
    setAnchor({
      right: { top: middleY, left: container.right },
      left: { top: middleY, left: container.left },
      top: { top: container.top, left: middleX },
      bottom: { top: container.bottom, left: middleX },
    }[/** @type {'right' | 'left' | 'top' | 'bottom'} */ (bestPosition.direction)]);
  };

  useEffect(() => {
    if (!isVisible) return undefined;
    calculatePosition();
    window.addEventListener('resize', calculatePosition);
    window.addEventListener('scroll', calculatePosition, true);
    return () => {
      window.removeEventListener('resize', calculatePosition);
      window.removeEventListener('scroll', calculatePosition, true);
    };
  }, [isVisible]);

  const getTooltipStyles = () => {
    // Enhanced base styles with larger text and stronger background
    const baseStyles = "z-[120] text-sm font-medium text-white bg-gray-600 fixed min-w-[140px] max-w-[320px] w-fit whitespace-normal shadow-lg border border-gray-700";

    // Larger notch with matching background
    const notchBaseStyles = "absolute bg-gray-600 w-3 h-3 rotate-45 border border-gray-700";

    switch (position) {
      case 'right':
        return {
          tooltip: `${baseStyles} ml-3 transform -translate-y-1/2 rounded-lg`,
          notch: `${notchBaseStyles} left-0 top-1/2 -translate-x-1/2 -translate-y-1/2`
        };
      case 'left':
        return {
          tooltip: `${baseStyles} -ml-3 transform -translate-x-full -translate-y-1/2 rounded-lg`,
          notch: `${notchBaseStyles} right-0 top-1/2 translate-x-1/2 -translate-y-1/2`
        };
      case 'top':
        return {
          tooltip: `${baseStyles} -mt-3 transform -translate-x-1/2 -translate-y-full rounded-lg`,
          notch: `${notchBaseStyles} bottom-0 left-1/2 -translate-x-1/2 translate-y-1/2`
        };
      case 'bottom':
        return {
          tooltip: `${baseStyles} mt-3 transform -translate-x-1/2 rounded-lg`,
          notch: `${notchBaseStyles} top-0 left-1/2 -translate-x-1/2 -translate-y-1/2`
        };
      default:
        return {
          tooltip: `${baseStyles} ml-3 transform -translate-y-1/2 rounded-lg`,
          notch: `${notchBaseStyles} left-0 top-1/2 -translate-x-1/2 -translate-y-1/2`
        };
    }
  };

  return (
    <div
      className="relative inline-block"
      ref={containerRef}
      onMouseEnter={() => setIsVisible(true)}
      onMouseLeave={() => setIsVisible(false)}
      // Also for the keyboard and touch: a focusable child (a button) shows it while it has the focus
      onFocus={() => setIsVisible(true)}
      onBlur={() => setIsVisible(false)}
    >
      {children}
      {isVisible && createPortal(
        <div
          ref={tooltipRef}
          role="tooltip"
          className={getTooltipStyles().tooltip}
          style={anchor}
        >
          <div className="relative px-4 py-2">
            {content}
            <div className={getTooltipStyles().notch} />
          </div>
        </div>,
        document.body,
      )}
    </div>
  );
};

export default Tooltip;
