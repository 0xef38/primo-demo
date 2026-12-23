import { Body, Controller, HttpCode, HttpStatus, Post } from '@nestjs/common';
import {
  ApiBadRequestResponse,
  ApiInternalServerErrorResponse,
  ApiOkResponse,
  ApiOperation,
  ApiTags,
} from '@nestjs/swagger';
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
@ApiInternalServerErrorResponse({ type: ErrorResponseDto })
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
    return {
      successful: true,
      error_code: '',
      data: this.cryptoService.encrypt(body.payload),
    };
  }

  @Post('get-decrypt-data')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Decrypt data1 and data2 back into the plaintext payload',
  })
  @ApiOkResponse({ type: DecryptResponseDto })
  @ApiBadRequestResponse({ type: ErrorResponseDto })
  getDecryptData(@Body() body: DecryptRequestDto): ApiResponse<DecryptOutput> {
    return {
      successful: true,
      error_code: '',
      data: { payload: this.cryptoService.decrypt(body.data1, body.data2) },
    };
  }
}
