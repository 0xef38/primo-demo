import { HttpException, HttpStatus } from '@nestjs/common';
import type { CryptoErrorCode } from '../../crypto/crypto.types';

export class ApiErrorException extends HttpException {
  readonly errorCode: CryptoErrorCode;

  constructor(errorCode: CryptoErrorCode, status: HttpStatus) {
    super(errorCode, status);
    this.errorCode = errorCode;
  }
}
