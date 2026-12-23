import { ApiProperty } from '@nestjs/swagger';
import { CRYPTO_ERROR_CODES, type CryptoErrorCode } from '../crypto.types';

export class EncryptDataDto {
  @ApiProperty({
    description: 'Base64-encoded RSA-encrypted AES key and IV',
    example: 'base64-encrypted-aes-key',
  })
  data1!: string;

  @ApiProperty({
    description: 'Base64-encoded AES-256-GCM encrypted payload (auth tag + ciphertext)',
    example: 'base64-encrypted-payload',
  })
  data2!: string;
}

export class EncryptResponseDto {
  @ApiProperty({ example: true })
  successful!: boolean;

  @ApiProperty({ example: '' })
  error_code!: string;

  @ApiProperty({ type: EncryptDataDto, nullable: true })
  data!: EncryptDataDto | null;
}

export class DecryptDataDto {
  @ApiProperty({
    description: 'Decrypted plaintext payload',
    example: 'Hello Primo',
  })
  payload!: string;
}

export class DecryptResponseDto {
  @ApiProperty({ example: true })
  successful!: boolean;

  @ApiProperty({ example: '' })
  error_code!: string;

  @ApiProperty({ type: DecryptDataDto, nullable: true })
  data!: DecryptDataDto | null;
}

export class ErrorResponseDto {
  @ApiProperty({ example: false })
  successful!: boolean;

  @ApiProperty({
    example: 'VALIDATION_ERROR',
    enum: [...CRYPTO_ERROR_CODES],
  })
  error_code!: CryptoErrorCode;

  @ApiProperty({ type: Object, nullable: true, example: null })
  data!: null;
}
