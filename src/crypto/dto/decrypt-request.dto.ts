import { ApiProperty } from '@nestjs/swagger';
import { IsNotEmpty, IsString } from 'class-validator';

export class DecryptRequestDto {
  @ApiProperty({
    description: 'Base64-encoded RSA-encrypted AES key and IV',
    required: true,
    example: 'base64-encrypted-aes-key',
  })
  @IsString()
  @IsNotEmpty()
  data1!: string;

  @ApiProperty({
    description: 'Base64-encoded AES-256-GCM encrypted payload (auth tag + ciphertext)',
    required: true,
    example: 'base64-encrypted-payload',
  })
  @IsString()
  @IsNotEmpty()
  data2!: string;
}
