import { ApiProperty } from '@nestjs/swagger';
import { IsDefined, IsNotEmpty, IsString } from 'class-validator';

export class DecryptRequestDto {
  @ApiProperty({
    description: 'Base64-encoded RSA-encrypted AES key',
    required: true,
    example: 'base64-encrypted-aes-key',
  })
  @IsDefined()
  @IsString()
  @IsNotEmpty()
  data1!: string;

  @ApiProperty({
    description: 'Base64-encoded AES-256-GCM encrypted payload (IV + auth tag + ciphertext)',
    required: true,
    example: 'base64-encrypted-payload',
  })
  @IsDefined()
  @IsString()
  @IsNotEmpty()
  data2!: string;
}
