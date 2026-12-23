import { ApiProperty } from '@nestjs/swagger';
import { IsDefined, IsString, MaxLength, MinLength } from 'class-validator';

export class EncryptRequestDto {
  @ApiProperty({
    description: 'Plaintext payload to encrypt',
    minLength: 0,
    maxLength: 2000,
    example: 'Hello Primo',
  })
  @IsDefined()
  @IsString()
  @MinLength(0)
  @MaxLength(2000)
  payload!: string;
}
