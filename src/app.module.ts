import { Module } from '@nestjs/common';
import { ConfigModule } from '@nestjs/config';
import { APP_FILTER } from '@nestjs/core';
import { ApiExceptionFilter } from './common/filters/api-exception.filter';
import { CryptoModule } from './crypto/crypto.module';

@Module({
  imports: [ConfigModule.forRoot({ isGlobal: true }), CryptoModule],
  providers: [{ provide: APP_FILTER, useClass: ApiExceptionFilter }],
})
export class AppModule {}
