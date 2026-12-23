import {
  ArgumentsHost,
  BadRequestException,
  Catch,
  ExceptionFilter,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import type { Response } from 'express';
import type { ApiResponse, CryptoErrorCode } from '../../crypto/crypto.types';
import { ApiErrorException } from '../errors/api-error.exception';

@Catch()
export class ApiExceptionFilter implements ExceptionFilter {
  catch(exception: unknown, host: ArgumentsHost): void {
    const response = host.switchToHttp().getResponse<Response>();
    const { status, errorCode } = this.mapException(exception);
    const body: ApiResponse<never> = {
      successful: false,
      error_code: errorCode,
      data: null,
    };

    response.status(status).json(body);
  }

  private mapException(exception: unknown): {
    readonly status: number;
    readonly errorCode: CryptoErrorCode;
  } {
    if (exception instanceof ApiErrorException) {
      return { status: exception.getStatus(), errorCode: exception.errorCode };
    }

    if (exception instanceof BadRequestException) {
      return { status: HttpStatus.BAD_REQUEST, errorCode: 'VALIDATION_ERROR' };
    }

    if (
      exception instanceof SyntaxError &&
      'status' in exception &&
      exception.status === HttpStatus.BAD_REQUEST
    ) {
      return { status: HttpStatus.BAD_REQUEST, errorCode: 'VALIDATION_ERROR' };
    }

    if (exception instanceof HttpException) {
      const status = exception.getStatus();
      const errorCode: CryptoErrorCode =
        status === HttpStatus.BAD_REQUEST ? 'VALIDATION_ERROR' : 'INTERNAL_ERROR';
      return { status, errorCode };
    }

    return { status: HttpStatus.INTERNAL_SERVER_ERROR, errorCode: 'INTERNAL_ERROR' };
  }
}
