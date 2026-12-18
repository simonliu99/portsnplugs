import { renameSync, writeFileSync } from 'node:fs';
import type { Reporter, TestCase } from '@playwright/test/reporter';

type Case = { location: TestCase['location']; titlePath: string[] };

export default class ProgressReporter implements Reporter {
  private sequence = 0;
  private lastCompleted: Case | null = null;
  private readonly file: string;

  constructor({ file }: { file: string }) {
    this.file = file;
  }

  private publish(stage: 'active' | 'between' | 'finished', active: Case | null) {
    const pending = this.file + '.pending';
    writeFileSync(pending, JSON.stringify({
      sequence: ++this.sequence,
      stage,
      active,
      lastCompleted: this.lastCompleted,
    }));
    renameSync(pending, this.file);
  }

  onTestBegin(test: TestCase) {
    this.publish('active', { location: test.location, titlePath: test.titlePath() });
  }

  onTestEnd(test: TestCase) {
    this.lastCompleted = { location: test.location, titlePath: test.titlePath() };
    this.publish('between', null);
  }

  onEnd() {
    this.publish('finished', null);
  }
}
