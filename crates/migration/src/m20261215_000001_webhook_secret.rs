//! An optional HMAC-SHA256 secret for an organization's webhook. When set, every delivery
//! carries a `X-Nanobom-Signature` header with the hex HMAC of the body, so the receiver can
//! verify it came from nanobom. Existing webhooks have no secret and send no signature.

use sea_orm_migration::{prelude::*, schema::*};

#[derive(DeriveMigrationName)]
pub struct Migration;

#[derive(DeriveIden)]
enum OrganizationWebhooks {
    Table,
    Secret,
}

#[async_trait::async_trait]
impl MigrationTrait for Migration {
    async fn up(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(OrganizationWebhooks::Table)
                    .add_column(text_null(OrganizationWebhooks::Secret))
                    .to_owned(),
            )
            .await
    }

    async fn down(&self, manager: &SchemaManager) -> Result<(), DbErr> {
        manager
            .alter_table(
                Table::alter()
                    .table(OrganizationWebhooks::Table)
                    .drop_column(OrganizationWebhooks::Secret)
                    .to_owned(),
            )
            .await
    }
}
