import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module';
import { configureApp } from './app.setup';

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create(AppModule);
  configureApp(app);

  const rawPort = process.env.PORT;
  const parsedPort = rawPort !== undefined && rawPort.trim().length > 0 ? Number(rawPort) : 3000;
  const port = Number.isInteger(parsedPort) && parsedPort > 0 ? parsedPort : 3000;

  await app.listen(port);
}

void bootstrap();
