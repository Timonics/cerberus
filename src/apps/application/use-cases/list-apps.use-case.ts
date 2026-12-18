import { Inject, Injectable } from '@nestjs/common';
import {
  TRANSACTION_RUNNER,
  TransactionRunner,
  Tx,
} from '../../../shared/domain';
import { App } from '../../domain/aggregates/app';
import {
  APP_REPOSITORY,
  AppRepository,
} from '../../domain/ports/app.repository.port';

/** Operator view: every registered app, newest first. */
@Injectable()
export class ListAppsUseCase {
  public constructor(
    @Inject(TRANSACTION_RUNNER) private readonly txRunner: TransactionRunner,
    @Inject(APP_REPOSITORY) private readonly repo: AppRepository,
  ) {}

  public execute(): Promise<ReadonlyArray<App>> {
    return this.txRunner.run((tx: Tx) => this.repo.listAll(tx));
  }
}
