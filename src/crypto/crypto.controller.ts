import { Body, Controller, HttpCode, HttpStatus, Post } from '@nestjs/common';
import { ApiBadRequestResponse, ApiOkResponse, ApiOperation, ApiTags } from '@nestjs/swagger';
import { ApiErrorException } from '../common/errors/api-error.exception';
import { CryptoService } from './crypto.service';
import type { ApiResponse, DecryptOutput, EncryptOutput } from './crypto.types';
import {
  DecryptResponseDto,
  EncryptResponseDto,
  ErrorResponseDto,
} from './dto/crypto-response.dto';
import { DecryptRequestDto } from './dto/decrypt-request.dto';
import { EncryptRequestDto } from './dto/encrypt-request.dto';

@ApiTags('crypto')
@Controller()
export class CryptoController {
  constructor(private readonly cryptoService: CryptoService) {}

  @Post('get-encrypt-data')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Encrypt a plaintext payload using AES-256-GCM and RSA',
  })
  @ApiOkResponse({ type: EncryptResponseDto })
  @ApiBadRequestResponse({ type: ErrorResponseDto })
  getEncryptData(@Body() body: EncryptRequestDto): ApiResponse<EncryptOutput> {
    try {
      const data = this.cryptoService.encrypt(body.payload);
      return {
        successful: true,
        error_code: '',
        data,
      };
    } catch {
      throw new ApiErrorException('ENCRYPTION_FAILED', HttpStatus.INTERNAL_SERVER_ERROR);
    }
  }

  @Post('get-decrypt-data')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Decrypt data1 and data2 back into the plaintext payload',
  })
  @ApiOkResponse({ type: DecryptResponseDto })
  @ApiBadRequestResponse({ type: ErrorResponseDto })
  getDecryptData(@Body() body: DecryptRequestDto): ApiResponse<DecryptOutput> {
    const result = this.cryptoService.decrypt(body.data1, body.data2);

    switch (result.kind) {
      case 'ok':
        return {
          successful: true,
          error_code: '',
          data: { payload: result.value },
        };
      case 'err':
        throw new ApiErrorException(result.code, HttpStatus.BAD_REQUEST);
      default: {
        const _exhaustive: never = result;
        throw new Error(`Unhandled decryption result: ${String(_exhaustive)}`);
      }
    }
  }
}
