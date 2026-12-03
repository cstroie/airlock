<?php

declare(strict_types=1);

namespace App\Bridge\Command;

use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

/**
 * Bridge worker loop (docs/ARCHITECTURE.md § 3–4).
 *
 * Claims jobs from the portal over mutual TLS, runs them against Orthanc,
 * the FHIR gateway and PACS, and reports the results. Run under systemd.
 */
#[AsCommand(name: 'airlock:bridge:run', description: 'Run the bridge worker loop')]
final class RunCommand extends Command
{
    protected function configure(): void
    {
        $this
            ->addOption('once', null, InputOption::VALUE_NONE, 'Process one claim cycle and exit')
            ->addOption('poll', null, InputOption::VALUE_REQUIRED, 'Seconds between empty polls', '5');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $output->writeln('<comment>airlock bridge: job handlers not implemented yet.</comment>');

        return Command::SUCCESS;
    }
}
