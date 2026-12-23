import { Module } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { loadRsaKeyPairFromEnv, RSA_KEY_PAIR } from '../config/rsa-key.config';
import { CryptoController } from './crypto.controller';
import { CryptoService } from './crypto.service';
import type { RsaKeyPair } from './crypto.types';

@Module({
  controllers: [CryptoController],
  providers: [
    {
      provide: RSA_KEY_PAIR,
      inject: [ConfigService],
      useFactory: (configService: ConfigService): RsaKeyPair =>
        loadRsaKeyPairFromEnv({
          RSA_PRIVATE_KEY: configService.get<string>('RSA_PRIVATE_KEY'),
          RSA_PUBLIC_KEY: configService.get<string>('RSA_PUBLIC_KEY'),
          RSA_PRIVATE_KEY_PATH: configService.get<string>('RSA_PRIVATE_KEY_PATH'),
          RSA_PUBLIC_KEY_PATH: configService.get<string>('RSA_PUBLIC_KEY_PATH'),
        }),
    },
    CryptoService,
  ],
  exports: [CryptoService],
})
export class CryptoModule {}
