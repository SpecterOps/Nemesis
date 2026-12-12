// @vitest-environment jsdom
// The SCCM log viewer offers to save the log only to who may save files (files:Download).
import assert from 'node:assert/strict';
import { render, screen } from '@testing-library/react';
import { describe, it } from 'vitest';

import SCCMLogViewer from './SCCMLogViewer';

const LOG = '<![LOG[Started]LOG]!><time="10:00:00.000+000" date="01-01-2026" component="ccmexec" context="" type="1" thread="1" file="">';

describe('SCCMLogViewer', () => {
  it('offers the download with files:Download', () => {
    render(<SCCMLogViewer fileContent={LOG} fileName="ccm.log" canDownload />);
    screen.getByTitle('Download log file');
  });

  it('offers none without it', () => {
    render(<SCCMLogViewer fileContent={LOG} fileName="ccm.log" />);
    assert.equal(screen.queryByTitle('Download log file'), null);
  });
});
