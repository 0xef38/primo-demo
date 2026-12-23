import { ApiProperty } from '@nestjs/swagger';
import { IsString, MaxLength } from 'class-validator';

export class EncryptRequestDto {
  @ApiProperty({
    description: 'Plaintext payload to encrypt',
    minLength: 0,
    maxLength: 2000,
    example: 'Hello Primo',
  })
  @IsString()
  @MaxLength(2000)
  payload!: string;
}
