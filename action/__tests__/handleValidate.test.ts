import * as core from '@actions/core';
import { describe, expect, it, jest } from '@jest/globals';
import { validate } from 'cfn-guard';
import { handleValidate } from '../src/handleValidate';
import { sarifResultFixture } from './__fixtures__/sarifFixtures';

jest.mock('cfn-guard', () => ({ validate: jest.fn() }));

describe('handleValidate', () => {
  it('publishes the SARIF report under both output names', async () => {
    jest.mocked(validate).mockResolvedValue(sarifResultFixture);

    await expect(handleValidate()).resolves.toBe(sarifResultFixture);

    const report = JSON.stringify(sarifResultFixture, null, 2);
    expect(core.setOutput).toHaveBeenCalledWith('report', report);
    expect(core.setOutput).toHaveBeenCalledWith('result', report);
  });
});
