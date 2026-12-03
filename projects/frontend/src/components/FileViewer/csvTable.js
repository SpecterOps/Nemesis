// Shapes parsed CSV rows for the data table

/**
 * Header names for the table: the first CSV row, widened to the longest row (newlines shown as spaces).
 * @param {string[][]} data
 * @returns {string[]}
 */
export const csvColumns = (data) => {
  if (!data.length) return [];
  const width = data.reduce((max, row) => Math.max(max, row.length), 0);
  return Array.from({ length: width }, (_, i) => {
    const name = data[0][i];
    return typeof name === 'string' && name.trim() ? name.replace(/\s*\n\s*/g, ' ') : `Column ${i + 1}`;
  });
};

/** @param {string[]} row @param {number} width */
export const padRow = (row, width) => (row.length >= width ? row : [...row, ...Array(width - row.length).fill('')]);
